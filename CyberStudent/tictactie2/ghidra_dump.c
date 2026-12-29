
//==================================================
// Function: _DT_INIT at 00101000
//==================================================

void _DT_INIT(void)

{
  if (PTR___gmon_start___00104fe8 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00104fe8)();
  }
  return;
}



//==================================================
// Function: FUN_00101020 at 00101020
//==================================================

void FUN_00101020(void)

{
  (*(code *)PTR_00104f60)();
  return;
}



//==================================================
// Function: FUN_00101110 at 00101110
//==================================================

void FUN_00101110(void)

{
  (*(code *)PTR___cxa_finalize_00104ff8)();
  return;
}



//==================================================
// Function: entry at 00101200
//==================================================

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00104fd8)
            (FUN_00101dda,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}



//==================================================
// Function: FUN_00101230 at 00101230
//==================================================

/* WARNING: Removing unreachable block (ram,0x00101243) */
/* WARNING: Removing unreachable block (ram,0x0010124f) */

void FUN_00101230(void)

{
  return;
}



//==================================================
// Function: FUN_00101260 at 00101260
//==================================================

/* WARNING: Removing unreachable block (ram,0x00101284) */
/* WARNING: Removing unreachable block (ram,0x00101290) */

void FUN_00101260(void)

{
  return;
}



//==================================================
// Function: _FINI_0 at 001012a0
//==================================================

void _FINI_0(void)

{
  if (DAT_001050b8 == '\0') {
    if (PTR___cxa_finalize_00104ff8 != (undefined *)0x0) {
      FUN_00101110(PTR_LOOP_00105008);
    }
    FUN_00101230();
    DAT_001050b8 = 1;
    return;
  }
  return;
}



//==================================================
// Function: FUN_001012e9 at 001012e9
//==================================================

int FUN_001012e9(long param_1)

{
  char local_b;
  char local_a;
  char local_9;
  
  local_b = '\0';
  while( true ) {
    if ('\a' < local_b) {
      return 0;
    }
    local_a = *(char *)(param_1 + *(int *)(&DAT_00105020 + (long)(int)local_b * 0xc));
    for (local_9 = '\x01'; (local_a != '\0' && (local_9 < '\x03')); local_9 = local_9 + '\x01') {
      if (local_a !=
          *(char *)(param_1 +
                   *(int *)(&DAT_00105020 + ((long)(int)local_b * 3 + (long)(int)local_9) * 4))) {
        local_a = '\0';
      }
    }
    if (local_a != '\0') break;
    local_b = local_b + '\x01';
  }
  return (int)local_a;
}



//==================================================
// Function: FUN_001013b4 at 001013b4
//==================================================

undefined8 FUN_001013b4(void)

{
  int iVar1;
  undefined8 uVar2;
  int local_10;
  int local_c;
  
  local_10 = 0;
  for (local_c = 0; local_c < 9; local_c = local_c + 1) {
    if ((&DAT_001050c8)[local_c] != '\0') {
      local_10 = local_10 + 1;
    }
  }
  iVar1 = FUN_001012e9(&DAT_001050c8);
  if (iVar1 == 0) {
    if (local_10 == 9) {
      DAT_001050c4 = 1;
    }
  }
  else {
    DAT_001050c0 = 1;
  }
  if (DAT_001050c0 != 0) {
    puts("It\'s not a draw ... that means you lost lol, get better!");
  }
  if (DAT_001050c4 != 0) {
    puts("GG, you won!\n");
  }
  if (((local_10 == 9) || (DAT_001050c0 != 0)) || (DAT_001050c4 != 0)) {
    uVar2 = 1;
  }
  else {
    uVar2 = 0;
  }
  return uVar2;
}



//==================================================
// Function: FUN_0010147b at 0010147b
//==================================================

void FUN_0010147b(void)

{
  puts("    +---+---+---+");
  printf("  3 | %c | %c | %c |\n",(ulong)(uint)(int)(char)PTR_DAT_00105088[DAT_001050ce],
         (ulong)(uint)(int)(char)PTR_DAT_00105088[DAT_001050cf],
         (ulong)(uint)(int)(char)PTR_DAT_00105088[DAT_001050d0]);
  puts("    +---+---+---+");
  printf("  2 | %c | %c | %c |\n",(ulong)(uint)(int)(char)PTR_DAT_00105088[DAT_001050cb],
         (ulong)(uint)(int)(char)PTR_DAT_00105088[DAT_001050cc],
         (ulong)(uint)(int)(char)PTR_DAT_00105088[DAT_001050cd]);
  puts("    +---+---+---+");
  printf("  1 | %c | %c | %c |\n",(ulong)(uint)(int)(char)PTR_DAT_00105088[DAT_001050c8],
         (ulong)(uint)(int)(char)PTR_DAT_00105088[DAT_001050c9],
         (ulong)(uint)(int)(char)PTR_DAT_00105088[DAT_001050ca]);
  puts("    +---+---+---+");
  puts("      a   b   c  \n");
  FUN_001013b4();
  return;
}



//==================================================
// Function: FUN_0010160f at 0010160f
//==================================================

ulong FUN_0010160f(long param_1,byte param_2,char param_3)

{
  ushort uVar1;
  long lVar2;
  char extraout_AH;
  int iVar3;
  void *pvVar4;
  undefined1 *puVar5;
  undefined8 unaff_RBX;
  undefined6 uVar7;
  ulong uVar6;
  long in_FS_OFFSET;
  int local_8c;
  int local_88;
  int local_84;
  int local_80;
  int local_7c;
  int local_78;
  int local_64 [3];
  undefined1 local_58 [16];
  undefined1 local_48 [16];
  undefined1 local_38 [16];
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  iVar3 = FUN_001012e9(param_1);
  uVar7 = (undefined6)((ulong)unaff_RBX >> 0x10);
  if ((iVar3 == 0) && (param_3 != '\0')) {
    local_58 = (undefined1  [16])0x0;
    local_48 = (undefined1  [16])0x0;
    local_38 = (undefined1  [16])0x0;
    for (local_8c = 0; local_8c < 3; local_8c = local_8c + 1) {
      pvVar4 = malloc(0x20);
      *(void **)(local_58 + (long)local_8c * 0x10) = pvVar4;
      if (*(long *)(local_58 + (long)local_8c * 0x10) == 0) {
        uVar6 = CONCAT62(uVar7,0xff);
        goto LAB_00101adf;
      }
      *(undefined4 *)(local_48 + (long)local_8c * 0x10 + -4) = 0x10;
    }
    for (local_88 = 0; local_88 < 9; local_88 = local_88 + 1) {
      if (*(char *)(param_1 + local_88) == '\0') {
        pvVar4 = malloc(9);
        if (pvVar4 == (void *)0x0) {
          uVar6 = CONCAT62(uVar7,0xff);
          goto LAB_00101adf;
        }
        for (local_84 = 0; local_84 < 9; local_84 = local_84 + 1) {
          *(undefined1 *)((long)pvVar4 + (long)local_84) = *(undefined1 *)(param_1 + local_84);
        }
        *(byte *)((long)local_88 + (long)pvVar4) = param_2;
        FUN_0010160f(pvVar4,(int)(char)(param_2 ^ 3),(int)(char)(param_3 + -1));
        free(pvVar4);
        lVar2 = *(long *)(local_58 + (long)(int)extraout_AH * 0x10);
        iVar3 = *(int *)(local_58 + (long)(int)extraout_AH * 0x10 + 8);
        *(int *)(local_58 + (long)(int)extraout_AH * 0x10 + 8) = iVar3 + 1;
        puVar5 = (undefined1 *)((long)iVar3 * 2 + lVar2);
        *puVar5 = (char)local_88;
        puVar5[1] = extraout_AH;
        if (*(int *)(local_58 + (long)(int)extraout_AH * 0x10 + 8) ==
            *(int *)(local_48 + (long)(int)extraout_AH * 0x10 + -4)) {
          *(int *)(local_48 + (long)(int)extraout_AH * 0x10 + -4) =
               *(int *)(local_48 + (long)(int)extraout_AH * 0x10 + -4) * 2;
          pvVar4 = realloc(*(void **)(local_58 + (long)(int)extraout_AH * 0x10),
                           (long)*(int *)(local_48 + (long)(int)extraout_AH * 0x10 + -4) * 2);
          *(void **)(local_58 + (long)(int)extraout_AH * 0x10) = pvVar4;
          if (*(long *)(local_58 + (long)(int)extraout_AH * 0x10) == 0) {
            uVar6 = CONCAT62(uVar7,0xff);
            goto LAB_00101adf;
          }
        }
      }
    }
    if (param_2 == DAT_00105081) {
      local_64[0] = (int)(char)param_2;
      local_64[1] = (int)(char)(param_2 ^ 3);
      local_64[2] = 0;
    }
    else {
      local_64[0] = 0;
      local_64[1] = (int)(char)(param_2 ^ 3);
      local_64[2] = (int)(char)param_2;
    }
    for (local_80 = 0; local_80 < 3; local_80 = local_80 + 1) {
      if (*(int *)(local_58 + (long)local_64[local_80] * 0x10 + 8) != 0) {
        lVar2 = *(long *)(local_58 + (long)local_64[local_80] * 0x10);
        iVar3 = rand();
        uVar1 = *(ushort *)
                 ((long)(iVar3 % *(int *)(local_58 + (long)local_64[local_80] * 0x10 + 8)) * 2 +
                 lVar2);
        for (local_7c = 0; local_7c < 3; local_7c = local_7c + 1) {
          free(*(void **)(local_58 + (long)local_7c * 0x10));
        }
        uVar6 = (ulong)uVar1;
        goto LAB_00101adf;
      }
    }
    for (local_78 = 0; local_78 < 3; local_78 = local_78 + 1) {
      free(*(void **)(local_58 + (long)local_78 * 0x10));
    }
    uVar6 = CONCAT62(uVar7,0xff);
  }
  else {
    uVar6 = CONCAT62(uVar7,CONCAT11((char)iVar3,0xff));
  }
LAB_00101adf:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar6 & 0xffffffff;
}



//==================================================
// Function: FUN_00101b01 at 00101b01
//==================================================

void FUN_00101b01(void)

{
  char cVar1;
  int local_14;
  int local_10;
  int local_c;
  
  local_14 = 0;
  local_10 = 0;
  for (local_c = 0; local_c < 9; local_c = local_c + 1) {
    if ((&DAT_001050c8)[local_c] == DAT_00105081) {
      local_14 = local_14 + 1;
    }
    if ((&DAT_001050c8)[local_c] == DAT_00105080) {
      local_10 = local_10 + 1;
    }
  }
  if ((local_14 <= local_10) && ((local_14 != local_10 || (DAT_00105080 != DAT_001050d4)))) {
    cVar1 = FUN_0010160f(&DAT_001050c8,(int)DAT_00105081,8);
    if (cVar1 == -1) {
      puts("Something went wrong.");
                    /* WARNING: Subroutine does not return */
      exit(1);
    }
    (&DAT_001050c8)[(int)cVar1] = DAT_00105081;
    printf("Computer move: %c%c\n",(ulong)((int)(cVar1 % '\x03') + 0x61),
           (ulong)((int)(cVar1 / '\x03') + 0x31));
    FUN_0010147b();
    return;
  }
  puts("You\'re cheating! I\'m not playing anymore.");
                    /* WARNING: Subroutine does not return */
  exit(1);
}



//==================================================
// Function: FUN_00101c73 at 00101c73
//==================================================

void FUN_00101c73(void)

{
  char cVar1;
  int iVar2;
  
  DAT_001050c0 = 0;
  DAT_001050c4 = 0;
  memset(&DAT_001050c8,0,9);
  DAT_001050d4 = (int)DAT_00105080;
  FUN_0010147b();
  printf("Your move first? (y/n): ");
  __isoc99_scanf(&DAT_001039b6,&DAT_001050d8);
  if (DAT_001050d8 != 'y') {
    DAT_001050d4 = (int)DAT_00105081;
    FUN_00101b01();
  }
  do {
    while( true ) {
      printf("Your move (a1-c3): ");
      __isoc99_scanf(&DAT_001039b6,&DAT_001050d8);
      cVar1 = (DAT_001050d9 + -0x31) * '\x03' + DAT_001050d8 + -0x61;
      if ((&DAT_001050c8)[(int)cVar1] == '\0') break;
      puts("That space is already occupied!\n");
    }
    (&DAT_001050c8)[(int)cVar1] = DAT_00105080;
    iVar2 = FUN_0010147b();
  } while ((iVar2 == 0) && (iVar2 = FUN_00101b01(), iVar2 == 0));
  return;
}



//==================================================
// Function: FUN_00101dda at 00101dda
//==================================================

undefined8 FUN_00101dda(void)

{
  time_t tVar1;
  long in_FS_OFFSET;
  undefined8 local_118;
  undefined8 local_110;
  undefined8 local_108;
  undefined8 local_100;
  undefined8 local_f8;
  undefined8 local_f0;
  undefined8 local_e8;
  undefined8 local_e0;
  undefined8 local_d8;
  undefined8 local_d0;
  undefined8 local_c8;
  undefined8 local_c0;
  undefined8 local_b8;
  undefined8 local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  undefined8 local_80;
  undefined8 local_78;
  undefined8 local_70;
  undefined8 local_68;
  undefined8 local_60;
  undefined8 local_58;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  undefined8 local_38;
  undefined8 local_30;
  undefined8 local_28;
  undefined8 local_20;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  setvbuf(stdin,(char *)0x0,2,0);
  setvbuf(stdout,(char *)0x0,2,0);
  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  puts(PTR_s__________________________________00105090);
  do {
    FUN_00101c73();
    if (DAT_001050c4 != 0) {
      __isoc99_scanf(&DAT_001039f1);
      puts("What name shall you be remembered by?");
      local_118 = 0;
      local_110 = 0;
      local_108 = 0;
      local_100 = 0;
      local_f8 = 0;
      local_f0 = 0;
      local_e8 = 0;
      local_e0 = 0;
      local_d8 = 0;
      local_d0 = 0;
      local_c8 = 0;
      local_c0 = 0;
      local_b8 = 0;
      local_b0 = 0;
      local_a8 = 0;
      local_a0 = 0;
      local_98 = 0;
      local_90 = 0;
      local_88 = 0;
      local_80 = 0;
      local_78 = 0;
      local_70 = 0;
      local_68 = 0;
      local_60 = 0;
      local_58 = 0;
      local_50 = 0;
      local_48 = 0;
      local_40 = 0;
      local_38 = 0;
      local_30 = 0;
      local_28 = 0;
      local_20 = 0;
      read(0,&local_118,0x200);
      printf("Congratulations %s",&local_118);
    }
    printf("Play again? (y/n): ");
    __isoc99_scanf(&DAT_001039b6,&DAT_001050d8);
  } while (DAT_001050d8 == 'y');
  puts("Goodbye! Thanks for playing!");
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return 0;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}



//==================================================
// Function: _DT_FINI at 0010206c
//==================================================

void _DT_FINI(void)

{
  return;
}


