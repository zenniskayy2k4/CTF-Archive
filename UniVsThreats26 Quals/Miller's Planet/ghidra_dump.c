
// ==================================================
// Function: _DT_INIT at 00401000
// ==================================================

void _DT_INIT(void)

{
  if (PTR___gmon_start___00404fe0 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00404fe0)();
  }
  return;
}



// ==================================================
// Function: FUN_00401020 at 00401020
// ==================================================

void FUN_00401020(void)

{
  (*(code *)PTR_00404ff8)();
  return;
}



// ==================================================
// Function: entry at 00401130
// ==================================================

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00404fd8)
            (FUN_00401467,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}



// ==================================================
// Function: FUN_00401160 at 00401160
// ==================================================

void FUN_00401160(void)

{
  return;
}



// ==================================================
// Function: FUN_00401170 at 00401170
// ==================================================

/* WARNING: Removing unreachable block (ram,0x0040117d) */
/* WARNING: Removing unreachable block (ram,0x00401187) */

void FUN_00401170(void)

{
  return;
}



// ==================================================
// Function: FUN_004011a0 at 004011a0
// ==================================================

/* WARNING: Removing unreachable block (ram,0x004011bf) */
/* WARNING: Removing unreachable block (ram,0x004011c9) */

void FUN_004011a0(void)

{
  return;
}



// ==================================================
// Function: _FINI_0 at 004011e0
// ==================================================

void _FINI_0(void)

{
  if (DAT_00405050 == '\0') {
    FUN_00401170();
    DAT_00405050 = 1;
    return;
  }
  return;
}



// ==================================================
// Function: FUN_00401216 at 00401216
// ==================================================

void FUN_00401216(void)

{
  int iVar1;
  
  do {
    iVar1 = getchar();
    if (iVar1 == 10) {
      return;
    }
  } while (iVar1 != -1);
  return;
}



// ==================================================
// Function: FUN_0040123a at 0040123a
// ==================================================

void FUN_0040123a(void)

{
  system("echo \'I\'ve waited years.\'");
  return;
}



// ==================================================
// Function: FUN_00401254 at 00401254
// ==================================================

void FUN_00401254(void)

{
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
  undefined4 local_20;
  undefined4 uStack_1c;
  undefined4 uStack_18;
  undefined8 local_14;
  
  local_98 = 0x636f6c2072756f59;
  local_90 = 0x20656d6974206c61;
  local_88 = 0x6572727563207369;
  local_80 = 0x73617020796c746e;
  local_78 = 0x67697320676e6973;
  local_70 = 0x746e61636966696e;
  local_68 = 0x65776f6c7320796c;
  local_60 = 0x45206e6168742072;
  local_58 = 0x6174532068747261;
  local_50 = 0x695420647261646e;
  local_48 = 0x697473450a2e656d;
  local_40 = 0x726120646574616d;
  local_38 = 0x6974206c61766972;
  local_30 = 0x656420746120656d;
  local_28 = 0x6f6974616e697473;
  local_20 = 0x38203a6e;
  uStack_1c = 0x61657920;
  uStack_18 = 0x66207372;
  local_14 = 0xa6f6e206d6f72;
  printf("%s",&local_98);
  return;
}



// ==================================================
// Function: FUN_00401386 at 00401386
// ==================================================

void FUN_00401386(void)

{
  puts(&DAT_00402028);
  return;
}



// ==================================================
// Function: FUN_004013a0 at 004013a0
// ==================================================

void FUN_004013a0(void)

{
  uint local_11c;
  char local_118 [264];
  char *local_10;
  
  local_10 = malloc(0x200);
  puts("What size will have you re message");
  __isoc99_scanf(&DAT_00402f9b,&local_11c);
  if (local_11c < 0x101) {
    puts("Enter you re message");
    FUN_00401216();
    fflush((FILE *)0x0);
    gets(local_118);
  }
  else {
    puts("Enter you re message");
    FUN_00401216();
    fflush((FILE *)0x0);
    gets(local_10);
  }
  return;
}



// ==================================================
// Function: FUN_00401467 at 00401467
// ==================================================

undefined8 FUN_00401467(void)

{
  FUN_00401386();
  FUN_00401254();
  FUN_004013a0();
  printf("%s","I\'ve waited years.");
  return 0;
}



// ==================================================
// Function: _DT_FINI at 004014b4
// ==================================================

void _DT_FINI(void)

{
  return;
}


