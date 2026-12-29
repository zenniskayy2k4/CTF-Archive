
//==================================================
// Function: _DT_INIT at 00101000
//==================================================

void _DT_INIT(void)

{
  if (PTR___gmon_start___00103fe8 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00103fe8)();
  }
  return;
}



//==================================================
// Function: FUN_00101020 at 00101020
//==================================================

void FUN_00101020(void)

{
  (*(code *)PTR_00103f70)();
  return;
}



//==================================================
// Function: FUN_001010f0 at 001010f0
//==================================================

void FUN_001010f0(void)

{
  (*(code *)PTR___cxa_finalize_00103ff8)();
  return;
}



//==================================================
// Function: entry at 001011c0
//==================================================

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fd8)
            (FUN_00101e0f,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}



//==================================================
// Function: FUN_001011f0 at 001011f0
//==================================================

/* WARNING: Removing unreachable block (ram,0x00101203) */
/* WARNING: Removing unreachable block (ram,0x0010120f) */

void FUN_001011f0(void)

{
  return;
}



//==================================================
// Function: FUN_00101220 at 00101220
//==================================================

/* WARNING: Removing unreachable block (ram,0x00101244) */
/* WARNING: Removing unreachable block (ram,0x00101250) */

void FUN_00101220(void)

{
  return;
}



//==================================================
// Function: _FINI_0 at 00101260
//==================================================

void _FINI_0(void)

{
  if (DAT_001040b8 == '\0') {
    if (PTR___cxa_finalize_00103ff8 != (undefined *)0x0) {
      FUN_001010f0(PTR_LOOP_00104008);
    }
    FUN_001011f0();
    DAT_001040b8 = 1;
    return;
  }
  return;
}



//==================================================
// Function: FUN_001012a9 at 001012a9
//==================================================

undefined8 FUN_001012a9(long param_1)

{
  char local_b;
  char local_a;
  char local_9;
  
  local_b = '\0';
  while( true ) {
    if ('\a' < local_b) {
      return 0;
    }
    local_a = *(char *)(param_1 + *(int *)(&DAT_00104020 + (long)(int)local_b * 0xc));
    for (local_9 = '\x01'; (local_a != ' ' && (local_9 < '\x03')); local_9 = local_9 + '\x01') {
      if (local_a !=
          *(char *)(param_1 +
                   *(int *)(&DAT_00104020 + ((long)(int)local_b * 3 + (long)(int)local_9) * 4))) {
        local_a = ' ';
      }
    }
    if (local_a != ' ') break;
    local_b = local_b + '\x01';
  }
  if (local_a == DAT_00104081) {
    return 1;
  }
  return 2;
}



//==================================================
// Function: FUN_00101388 at 00101388
//==================================================

undefined8 FUN_00101388(void)

{
  char cVar1;
  undefined8 uVar2;
  int local_10;
  int local_c;
  
  local_10 = 0;
  for (local_c = 0; local_c < 9; local_c = local_c + 1) {
    if ((&DAT_001040c8)[local_c] != ' ') {
      local_10 = local_10 + 1;
    }
  }
  cVar1 = FUN_001012a9(&DAT_001040c8);
  if (cVar1 == '\0') {
    if (local_10 == 9) {
      DAT_001040c4 = 1;
    }
  }
  else {
    DAT_001040c0 = 1;
  }
  if (DAT_001040c0 != 0) {
    puts("It\'s not a draw ... that means you lost lol, get better!");
  }
  if (DAT_001040c4 != 0) {
    puts("GG, you won!\n");
  }
  if (((local_10 == 9) || (DAT_001040c0 != 0)) || (DAT_001040c4 != 0)) {
    uVar2 = 1;
  }
  else {
    uVar2 = 0;
  }
  return uVar2;
}



//==================================================
// Function: FUN_0010144f at 0010144f
//==================================================

void FUN_0010144f(void)

{
  if (DAT_00104080 != '\0') {
    puts("    +---+---+---+");
    printf("  3 | %c | %c | %c |\n",(ulong)(uint)(int)DAT_001040d8[6],
           (ulong)(uint)(int)DAT_001040d8[7],(ulong)(uint)(int)DAT_001040d8[8]);
    puts("    +---+---+---+");
    printf("  2 | %c | %c | %c |\n",(ulong)(uint)(int)DAT_001040d8[3],
           (ulong)(uint)(int)DAT_001040d8[4],(ulong)(uint)(int)DAT_001040d8[5]);
    puts("    +---+---+---+");
    printf("  1 | %c | %c | %c |\n",(ulong)(uint)(int)*DAT_001040d8,
           (ulong)(uint)(int)DAT_001040d8[1],(ulong)(uint)(int)DAT_001040d8[2]);
    puts("    +---+---+---+");
    puts("      a   b   c  \n");
  }
  FUN_00101388();
  return;
}



//==================================================
// Function: FUN_00101594 at 00101594
//==================================================

ulong FUN_00101594(long param_1,byte param_2,char param_3)

{
  ushort uVar1;
  long lVar2;
  char cVar3;
  int iVar4;
  char extraout_AH;
  void *pvVar5;
  undefined1 *puVar6;
  undefined8 unaff_RBX;
  undefined6 uVar8;
  ulong uVar7;
  long in_FS_OFFSET;
  int local_88;
  int local_84;
  int local_80;
  int local_7c;
  int local_78;
  int local_74;
  int local_64 [3];
  undefined1 local_58 [16];
  undefined1 local_48 [16];
  undefined1 local_38 [16];
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  cVar3 = FUN_001012a9(param_1);
  uVar8 = (undefined6)((ulong)unaff_RBX >> 0x10);
  if ((cVar3 == '\0') && (param_3 != '\0')) {
    local_58 = (undefined1  [16])0x0;
    local_48 = (undefined1  [16])0x0;
    local_38 = (undefined1  [16])0x0;
    for (local_88 = 0; local_88 < 3; local_88 = local_88 + 1) {
      pvVar5 = malloc(0x20);
      *(void **)(local_58 + (long)local_88 * 0x10) = pvVar5;
      if (*(long *)(local_58 + (long)local_88 * 0x10) == 0) {
        uVar7 = CONCAT62(uVar8,0xff);
        goto LAB_00101a5f;
      }
      *(undefined4 *)(local_48 + (long)local_88 * 0x10 + -4) = 0x10;
    }
    for (local_84 = 0; local_84 < 9; local_84 = local_84 + 1) {
      if (*(char *)(param_1 + local_84) == ' ') {
        pvVar5 = malloc(9);
        if (pvVar5 == (void *)0x0) {
          uVar7 = CONCAT62(uVar8,0xff);
          goto LAB_00101a5f;
        }
        for (local_80 = 0; local_80 < 9; local_80 = local_80 + 1) {
          *(undefined1 *)((long)pvVar5 + (long)local_80) = *(undefined1 *)(param_1 + local_80);
        }
        *(undefined *)((long)pvVar5 + (long)local_84) = (&DAT_00104083)[(int)(char)param_2];
        FUN_00101594(pvVar5,(int)(char)(param_2 ^ 3),(int)(char)(param_3 + -1));
        free(pvVar5);
        lVar2 = *(long *)(local_58 + (long)(int)extraout_AH * 0x10);
        iVar4 = *(int *)(local_58 + (long)(int)extraout_AH * 0x10 + 8);
        *(int *)(local_58 + (long)(int)extraout_AH * 0x10 + 8) = iVar4 + 1;
        puVar6 = (undefined1 *)((long)iVar4 * 2 + lVar2);
        *puVar6 = (char)local_84;
        puVar6[1] = extraout_AH;
        if (*(int *)(local_58 + (long)(int)extraout_AH * 0x10 + 8) ==
            *(int *)(local_48 + (long)(int)extraout_AH * 0x10 + -4)) {
          *(int *)(local_48 + (long)(int)extraout_AH * 0x10 + -4) =
               *(int *)(local_48 + (long)(int)extraout_AH * 0x10 + -4) * 2;
          pvVar5 = realloc(*(void **)(local_58 + (long)(int)extraout_AH * 0x10),
                           (long)*(int *)(local_48 + (long)(int)extraout_AH * 0x10 + -4) * 2);
          *(void **)(local_58 + (long)(int)extraout_AH * 0x10) = pvVar5;
          if (*(long *)(local_58 + (long)(int)extraout_AH * 0x10) == 0) {
            uVar7 = CONCAT62(uVar8,0xff);
            goto LAB_00101a5f;
          }
        }
      }
    }
    if (param_2 == 2) {
      local_64[0] = 2;
      local_64[1] = 1;
      local_64[2] = 0;
    }
    else {
      local_64[0] = 0;
      local_64[1] = (int)(char)(param_2 ^ 3);
      local_64[2] = (int)(char)param_2;
    }
    for (local_7c = 0; local_7c < 3; local_7c = local_7c + 1) {
      if (*(int *)(local_58 + (long)local_64[local_7c] * 0x10 + 8) != 0) {
        lVar2 = *(long *)(local_58 + (long)local_64[local_7c] * 0x10);
        iVar4 = rand();
        uVar1 = *(ushort *)
                 ((long)(iVar4 % *(int *)(local_58 + (long)local_64[local_7c] * 0x10 + 8)) * 2 +
                 lVar2);
        for (local_78 = 0; local_78 < 3; local_78 = local_78 + 1) {
          free(*(void **)(local_58 + (long)local_78 * 0x10));
        }
        uVar7 = (ulong)uVar1;
        goto LAB_00101a5f;
      }
    }
    for (local_74 = 0; local_74 < 3; local_74 = local_74 + 1) {
      free(*(void **)(local_58 + (long)local_74 * 0x10));
    }
    uVar7 = CONCAT62(uVar8,0xff);
  }
  else {
    uVar7 = CONCAT62(uVar8,CONCAT11(cVar3,0xff));
  }
LAB_00101a5f:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar7 & 0xffffffff;
}



//==================================================
// Function: FUN_00101a81 at 00101a81
//==================================================

void FUN_00101a81(void)

{
  char cVar1;
  int local_14;
  int local_10;
  int local_c;
  
  local_14 = 0;
  local_10 = 0;
  for (local_c = 0; local_c < 9; local_c = local_c + 1) {
    if ((&DAT_001040c8)[local_c] == DAT_00104082) {
      local_14 = local_14 + 1;
    }
    if ((&DAT_001040c8)[local_c] == DAT_00104081) {
      local_10 = local_10 + 1;
    }
  }
  if ((local_14 <= local_10) && ((local_14 != local_10 || (DAT_00104081 != DAT_001040e0)))) {
    cVar1 = FUN_00101594(&DAT_001040c8,2,8);
    if (cVar1 == -1) {
      puts("Something went wrong.");
                    /* WARNING: Subroutine does not return */
      exit(1);
    }
    (&DAT_001040c8)[(int)cVar1] = DAT_00104082;
    printf("Computer move: %c%c\n",(ulong)((int)(cVar1 % '\x03') + 0x61),
           (ulong)((int)(cVar1 / '\x03') + 0x31));
    FUN_0010144f();
    return;
  }
  puts("You\'re cheating! I\'m not playing anymore.");
                    /* WARNING: Subroutine does not return */
  exit(1);
}



//==================================================
// Function: FUN_00101bec at 00101bec
//==================================================

void FUN_00101bec(void)

{
  char cVar1;
  int iVar2;
  long in_FS_OFFSET;
  int local_18;
  undefined2 local_13;
  undefined1 local_11;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_13 = 0;
  local_11 = 0;
  printf("Your character? (X/O): ");
  __isoc99_scanf(&DAT_001029ad,&local_13);
  DAT_00104081 = (char)local_13;
  if ((char)local_13 != 'X') {
    DAT_00104082 = 'X';
  }
  DAT_00104084 = (char)local_13;
  DAT_00104085 = DAT_00104082;
  DAT_001040c0 = 0;
  DAT_001040c4 = 0;
  for (local_18 = 0; local_18 < 9; local_18 = local_18 + 1) {
    (&DAT_001040c8)[local_18] = 0x20;
  }
  DAT_001040e0 = (int)DAT_00104081;
  FUN_0010144f();
  printf("Your move first? (y/n): ");
  __isoc99_scanf(&DAT_001029ad,&local_13);
  if ((char)local_13 != 'y') {
    DAT_001040e0 = (int)DAT_00104082;
    FUN_00101a81();
  }
  do {
    while( true ) {
      printf("Your move (a1-c3): ");
      __isoc99_scanf(&DAT_001029ad,&local_13);
      cVar1 = (local_13._1_1_ + -0x31) * '\x03' + (char)local_13 + -0x61;
      if (((((&DAT_001040c8)[(int)cVar1] != DAT_00104081) &&
           ((&DAT_001040c8)[(int)cVar1] != DAT_00104082)) || ('\b' < cVar1)) || (cVar1 < '\0'))
      break;
      puts("That space is already occupied!\n");
    }
    (&DAT_001040c8)[(int)cVar1] = DAT_00104081;
    iVar2 = FUN_0010144f();
  } while ((iVar2 == 0) && (iVar2 = FUN_00101a81(), iVar2 == 0));
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}



//==================================================
// Function: FUN_00101e0f at 00101e0f
//==================================================

undefined8 FUN_00101e0f(void)

{
  time_t tVar1;
  long in_FS_OFFSET;
  undefined2 local_13;
  undefined1 local_11;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  setvbuf(stdin,(char *)0x0,2,0);
  setvbuf(stdout,(char *)0x0,2,0);
  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  puts(PTR_s__________________________________00104090);
  DAT_001040d8 = &DAT_001040c8;
  do {
    FUN_00101bec();
    local_13 = 0;
    local_11 = 0;
    printf("Play again? (y/n): ");
    __isoc99_scanf(&DAT_00104087,&local_13);
  } while ((char)local_13 == 'y');
  puts("Goodbye! Thanks for playing!");
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return 0;
}



//==================================================
// Function: _DT_FINI at 00101f0c
//==================================================

void _DT_FINI(void)

{
  return;
}


