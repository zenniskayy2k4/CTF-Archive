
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
  (*(code *)PTR_00104f70)();
  return;
}


// Function: FUN_001011c0

undefined8 FUN_001011c0(void)

{
  bool bVar1;
  byte bVar2;
  uint uVar3;
  char *pcVar4;
  ssize_t sVar5;
  size_t sVar6;
  void *pvVar7;
  byte bVar8;
  long lVar9;
  int *piVar10;
  size_t sVar11;
  uint uVar12;
  uint uVar13;
  ulong uVar14;
  ulong uVar15;
  long lVar16;
  uint uVar17;
  byte *pbVar18;
  uint uVar19;
  uint local_5f4;
  byte local_5c8 [64];
  byte local_588 [32];
  code *local_568;
  ulong local_560;
  undefined1 local_558 [16];
  undefined8 local_548;
  byte local_538 [1288];
  
  uVar19 = 0;
  local_558 = (undefined1  [16])0x0;
  uVar14 = (ulong)local_588 >> 4;
  local_588[0] = 0;
  local_588[1] = 0;
  local_588[2] = 0;
  local_588[3] = 0;
  local_588[4] = 0;
  local_588[5] = 0;
  local_588[6] = 0;
  local_588[7] = 0;
  uVar13 = (uint)uVar14;
  uVar17 = uVar13 ^ 0x5a17c3d9;
  local_588[8] = 0x11;
  local_588[9] = 1;
  local_588[10] = 0;
  local_588[0xb] = 0;
  local_588[0xc] = 0;
  local_588[0xd] = 0;
  local_588[0xe] = 0;
  local_588[0xf] = 0;
  bVar2 = ((byte)uVar14 ^ 0x7e) & 0xf;
  local_568 = FUN_00101b50;
  local_588[0x10] = 0;
  local_588[0x11] = 0;
  local_588[0x12] = 0;
  local_588[0x13] = 0;
  local_588[0x14] = 0;
  local_588[0x15] = 0;
  local_588[0x16] = 0;
  local_588[0x17] = 0;
  local_560 = (ulong)uVar17 << 0x20 ^ 0x686f7573654f7e34;
  pbVar18 = local_538;
  for (lVar9 = 0xa0; lVar9 != 0; lVar9 = lVar9 + -1) {
    pbVar18[0] = 0;
    pbVar18[1] = 0;
    pbVar18[2] = 0;
    pbVar18[3] = 0;
    pbVar18[4] = 0;
    pbVar18[5] = 0;
    pbVar18[6] = 0;
    pbVar18[7] = 0;
    pbVar18 = pbVar18 + 8;
  }
  local_588[0x18] = 0;
  local_588[0x19] = 0;
  local_588[0x1a] = 0;
  local_588[0x1b] = 0;
  local_588[0x1c] = 0;
  local_588[0x1d] = 0;
  local_588[0x1e] = 0;
  local_588[0x1f] = 0;
  local_548 = 0;
  setbuf(stdin,(char *)0x0);
  setbuf(stdout,(char *)0x0);
  setbuf(stderr,(char *)0x0);
  puts("welcome to the velvet table.");
  puts("house policy: all sales final.");
  __printf_chk(1,"table marker: 0x%08x\n",uVar13 ^ 0x9ac90307);
  bVar1 = false;
  local_5f4 = 0;
LAB_00101330:
  while( true ) {
    uVar19 = uVar19 + 1;
    puts("");
    puts("1) reserve");
    puts("2) cashout");
    puts("3) update");
    puts("4) inspect");
    puts("5) dealer-note");
    puts("6) payout");
    puts("7) settle-ledger");
    puts("8) leave");
    __printf_chk(1,&DAT_001020b3);
    pcVar4 = fgets((char *)local_5c8,0x40,stdin);
    if (pcVar4 != (char *)0x0) break;
switchD_001013f5_caseD_0:
    puts("unknown choice.");
  }
  lVar9 = strtol((char *)local_5c8,(char **)0x0,10);
  if (lVar9 == 1) {
    __printf_chk(1,"seat: ");
    pcVar4 = fgets((char *)local_5c8,0x40,stdin);
    if ((pcVar4 == (char *)0x0) ||
       (uVar14 = strtol((char *)local_5c8,(char **)0x0,10), 0xf < uVar14)) goto LAB_00101898;
    __printf_chk(1,"size: ");
    sVar6 = FUN_00101ba0();
    if (sVar6 - 0x80 < 0x101) {
      lVar16 = (long)(int)(((uint)bVar2 ^ (uint)uVar14) + 3 & 0xf);
      lVar9 = lVar16 * 0x18;
      if (*(int *)(&DAT_001050b0 + lVar9) == 0) {
        pvVar7 = malloc(sVar6);
        *(void **)(&DAT_001050a0 + lVar9) = pvVar7;
        if (pvVar7 == (void *)0x0) {
          puts("reservation failed.");
                    /* WARNING: Subroutine does not return */
          exit(1);
        }
        piVar10 = (int *)&DAT_00105084;
        uVar13 = DAT_00105084;
        if (sVar6 == 0x100) {
LAB_001018d8:
          if (uVar13 != 0) {
            *piVar10 = uVar13 - 1;
          }
        }
        else if (sVar6 == 0x180) {
          piVar10 = (int *)&DAT_00105080;
          uVar13 = DAT_00105080;
          goto LAB_001018d8;
        }
        local_5f4 = local_5f4 + 2;
        lVar16 = lVar16 * 0x18;
        *(size_t *)(&DAT_001050a8 + lVar16) = sVar6;
        *(undefined4 *)(&DAT_001050b0 + lVar16) = 1;
        __printf_chk(1,"reservation confirmed: %p\n",pvVar7);
      }
      else {
        puts("seat occupied.");
      }
    }
    else {
      puts("size rejected.");
    }
    goto LAB_00101330;
  }
  switch(lVar9) {
  default:
    goto switchD_001013f5_caseD_0;
  case 2:
    __printf_chk(1,"seat: ");
    uVar14 = FUN_00101ba0();
    if (uVar14 < 0x10) {
      uVar14 = (ulong)(((uint)bVar2 ^ (uint)uVar14) + 3 & 0xf);
      if ((*(void **)(&DAT_001050a0 + uVar14 * 0x18) == (void *)0x0) ||
         (*(int *)(&DAT_001050b0 + uVar14 * 0x18) == 0)) goto LAB_00101758;
      free(*(void **)(&DAT_001050a0 + uVar14 * 0x18));
      *(undefined4 *)(&DAT_001050b0 + uVar14 * 0x18) = 0;
      if (*(long *)(&DAT_001050a8 + uVar14 * 0x18) == 0x100) {
        piVar10 = (int *)&DAT_00105084;
        uVar13 = DAT_00105084;
LAB_001019b8:
        if (uVar13 < 7) {
          *piVar10 = uVar13 + 1;
          *(undefined8 *)(&DAT_001050a0 + uVar14 * 0x18) = 0;
        }
      }
      else if (*(long *)(&DAT_001050a8 + uVar14 * 0x18) == 0x180) {
        piVar10 = (int *)&DAT_00105080;
        uVar13 = DAT_00105080;
        goto LAB_001019b8;
      }
      local_5f4 = local_5f4 + 1;
      puts("cashed out.");
      goto LAB_00101330;
    }
    break;
  case 3:
    __printf_chk(1,"seat: ");
    uVar14 = FUN_00101ba0();
    if (uVar14 < 0x10) {
      uVar14 = (ulong)(((uint)bVar2 ^ (uint)uVar14) + 3 & 0xf);
      if (*(long *)(&DAT_001050a0 + uVar14 * 0x18) == 0) {
LAB_00101758:
        puts("empty seat.");
      }
      else {
        __printf_chk(1,"length: ");
        lVar9 = FUN_00101ba0();
        if (lVar9 - 1U < 0x400) {
          puts("data:");
          sVar6 = FUN_00101be0(local_538,lVar9);
          if (bVar1) {
            memcpy(*(void **)(&DAT_001050a0 + uVar14 * 0x18),local_538,sVar6);
          }
          else if (sVar6 != 0) {
            sVar11 = 0;
            bVar8 = (byte)uVar17 & 1;
            do {
              if ((bVar8 & 1) == 0) {
                *(byte *)(*(long *)(&DAT_001050a0 + uVar14 * 0x18) + sVar11) = local_538[sVar11];
              }
              sVar11 = sVar11 + 1;
              bVar8 = bVar8 + 1;
            } while (sVar6 != sVar11);
          }
          puts("updated.");
        }
        else {
          puts("length rejected.");
        }
      }
      goto LAB_00101330;
    }
    break;
  case 4:
    __printf_chk(1,"seat: ");
    uVar14 = FUN_00101ba0();
    if (uVar14 < 0x10) {
      uVar13 = ((uint)bVar2 ^ (uint)uVar14) + 3;
      uVar14 = (ulong)(uVar13 & 0xf);
      lVar9 = uVar14 * 0x18;
      uVar13 = uVar13 & 0xf;
      if (*(long *)(&DAT_001050a0 + lVar9) == 0) goto LAB_00101758;
      uVar14 = *(ulong *)(&DAT_001050a8 + uVar14 * 0x18);
      uVar15 = 0x40;
      if (uVar14 < 0x41) {
        uVar15 = uVar14;
      }
      if (uVar14 != 0) {
        uVar12 = 0;
        uVar14 = 0;
        do {
          uVar3 = uVar13 * 0x45d9f3b ^ uVar17 ^ uVar12;
          bVar8 = (char)uVar13 + (char)uVar14 & 7;
          local_5c8[0] = ((byte)(uVar3 << bVar8) | (byte)(uVar3 >> 0x20 - bVar8)) ^
                         *(byte *)(*(long *)(&DAT_001050a0 + lVar9) + uVar14);
          sVar5 = write(1,local_5c8,1);
          if (sVar5 < 0) {
            puts("io error.");
            break;
          }
          uVar14 = uVar14 + 1;
          uVar12 = uVar12 + 0x9e37;
        } while (uVar14 < uVar15);
      }
      puts("");
      goto LAB_00101330;
    }
    break;
  case 5:
    if (((int)local_5f4 < 5) || ((uVar19 & 3) != 0)) {
      puts("dealer busy.");
    }
    else {
      puts("dealer-note bytes (32):");
      lVar9 = FUN_00101be0(local_538,0x20);
      lVar16 = 0;
      if (lVar9 != 0) {
        uVar13 = 0;
        do {
          uVar12 = uVar17 ^ uVar13;
          uVar13 = uVar13 + 0x27d4eb2d;
          local_588[lVar16] = ((byte)uVar12 ^ (byte)(uVar12 >> 0x10)) * 'k' ^ local_538[lVar16];
          lVar16 = lVar16 + 1;
        } while (lVar9 != lVar16);
      }
      puts("noted.");
    }
    goto LAB_00101330;
  case 6:
    if ((local_5f4 & 1) == 0) {
      puts("payout locked.");
    }
    else if (local_560 == ((ulong)uVar17 << 0x20 ^ (ulong)local_568 ^ 0x686f7573655f6564)) {
      (*local_568)();
    }
    else {
      puts("house edge.");
    }
    goto LAB_00101330;
  case 7:
    goto switchD_001013f5_caseD_7;
  case 8:
    puts("goodbye.");
    return 0;
  }
LAB_00101898:
  puts("invalid seat.");
  goto LAB_00101330;
switchD_001013f5_caseD_7:
  if ((int)local_5f4 < 7) {
    puts("ledger mismatch.");
  }
  else {
    puts("ledger settled.");
    bVar1 = true;
  }
  goto LAB_00101330;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00104fd8)
            (FUN_001011c0,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00101a90

/* WARNING: Removing unreachable block (ram,0x00101aa3) */
/* WARNING: Removing unreachable block (ram,0x00101aaf) */

void FUN_00101a90(void)

{
  return;
}


// Function: FUN_00101ac0

/* WARNING: Removing unreachable block (ram,0x00101ae4) */
/* WARNING: Removing unreachable block (ram,0x00101af0) */

void FUN_00101ac0(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00105068 == '\0') {
    if (PTR___cxa_finalize_00104ff8 != (undefined *)0x0) {
      __cxa_finalize(PTR_LOOP_00105008);
    }
    FUN_00101a90();
    DAT_00105068 = 1;
    return;
  }
  return;
}


// Function: FUN_00101b50

void FUN_00101b50(void)

{
  puts("ticket rejected.");
  return;
}


// Function: FUN_00101b60

void FUN_00101b60(void)

{
  int iVar1;
  
  puts("yay.");
  iVar1 = system("/bin/sh");
  if (iVar1 != -1) {
    return;
  }
  puts("something has gone terribly wrong");
  return;
}


// Function: FUN_00101ba0

long FUN_00101ba0(void)

{
  char *pcVar1;
  long lVar2;
  char acStack_48 [64];
  
  pcVar1 = fgets(acStack_48,0x40,stdin);
  if (pcVar1 == (char *)0x0) {
    lVar2 = -1;
  }
  else {
    lVar2 = strtol(acStack_48,(char **)0x0,10);
  }
  return lVar2;
}


// Function: FUN_00101be0

ulong FUN_00101be0(long param_1,ulong param_2)

{
  ssize_t sVar1;
  ulong uVar2;
  
  if (param_2 == 0) {
    uVar2 = 0;
  }
  else {
    uVar2 = 0;
    do {
      sVar1 = read(0,(void *)(param_1 + uVar2),param_2 - uVar2);
      if (sVar1 < 1) {
        return uVar2;
      }
      uVar2 = uVar2 + sVar1;
    } while (uVar2 < param_2);
  }
  return uVar2;
}


// Function: FUN_00101c30

void FUN_00101c30(void)

{
  puts(&DAT_00102218);
  return;
}


// Function: FUN_00101c40

void FUN_00101c40(void)

{
  byte bVar1;
  char cVar2;
  int iVar3;
  undefined *puVar4;
  ulong uVar5;
  
  cVar2 = '\n';
  puVar4 = &DAT_00102608;
  iVar3 = -8;
  uVar5 = 0;
  do {
    if (cVar2 < '\0') {
LAB_00101c70:
      bVar1 = puVar4[1];
    }
    else {
      if (-1 < iVar3 + 6) {
        uVar5 = uVar5 + 1;
        if (0x3ff < uVar5) {
          return;
        }
        iVar3 = iVar3 + -2;
        goto LAB_00101c70;
      }
      bVar1 = puVar4[1];
      iVar3 = iVar3 + 6;
    }
    if (bVar1 == 0) {
      return;
    }
    puVar4 = puVar4 + 1;
    if (bVar1 == 0x3d) {
      return;
    }
    cVar2 = (&DAT_00102c20)[bVar1];
  } while( true );
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

