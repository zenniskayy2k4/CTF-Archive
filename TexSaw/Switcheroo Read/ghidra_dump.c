
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00403fe0 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00403fe0)();
  }
  return;
}


// Function: FUN_00401020

void FUN_00401020(void)

{
  (*(code *)PTR_00403ff8)();
  return;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00403fd8)
            (FUN_00401850,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00401100

void FUN_00401100(void)

{
  return;
}


// Function: FUN_00401110

/* WARNING: Removing unreachable block (ram,0x0040111d) */
/* WARNING: Removing unreachable block (ram,0x00401127) */

void FUN_00401110(void)

{
  return;
}


// Function: FUN_00401140

/* WARNING: Removing unreachable block (ram,0x0040115f) */
/* WARNING: Removing unreachable block (ram,0x00401169) */

void FUN_00401140(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_0040406b == '\0') {
    FUN_00401110();
    DAT_0040406b = 1;
    return;
  }
  return;
}


// Function: FUN_004011b6

void FUN_004011b6(char *param_1,int param_2)

{
  char local_38 [40];
  undefined4 local_10;
  int local_c;
  
  local_10 = 0;
  strcpy(local_38,param_1);
  for (local_c = 0; local_c < 0x1b; local_c = local_c + 1) {
    param_1[(local_c + param_2) % 0x1b] = local_38[local_c];
  }
  param_1[0x1b] = '\0';
  return;
}


// Function: FUN_00401250

void FUN_00401250(long param_1)

{
  int local_c;
  
  for (local_c = 0; local_c < 0x1b; local_c = local_c + 1) {
    printf("%d\n",(ulong)(uint)(int)*(char *)(param_1 + local_c));
  }
  return;
}


// Function: FUN_0040129c

char FUN_0040129c(char param_1)

{
  if ((((param_1 < '0') || ('9' < param_1)) && ((param_1 < 'a' || ('f' < param_1)))) &&
     ((param_1 < 'A' || ('F' < param_1)))) {
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  return param_1;
}


// Function: FUN_004012df

void FUN_004012df(long param_1,uint param_2)

{
  int iVar1;
  undefined4 local_10;
  undefined4 local_c;
  
  if ((param_2 & 1) == 0) {
    for (local_c = 0; local_c < (int)param_2; local_c = local_c + 1) {
      iVar1 = (int)(local_c * param_2) % 0x1b;
      *(char *)(param_1 + iVar1) = *(char *)(param_1 + iVar1) + (char)param_2;
    }
    FUN_004011b6(param_1,param_2);
  }
  else {
    FUN_004011b6(param_1,param_2);
    for (local_10 = 0; local_10 < (int)param_2; local_10 = local_10 + 1) {
      iVar1 = (int)(local_10 + param_2) % 0x1b;
      *(char *)(param_1 + iVar1) = *(char *)(param_1 + iVar1) - (char)param_2;
    }
  }
  return;
}


// Function: FUN_004013fd

void FUN_004013fd(char *param_1)

{
  int iVar1;
  long lVar2;
  char local_38;
  undefined1 local_37;
  undefined1 local_36;
  char local_35;
  undefined1 local_34;
  undefined1 local_33;
  char local_32;
  undefined1 local_31;
  undefined1 local_30;
  char local_2f;
  undefined1 local_2e;
  undefined1 local_2d;
  undefined1 local_2c;
  char local_2b;
  char local_2a;
  char local_29;
  char local_28;
  char local_27;
  char local_26;
  char local_25;
  char local_24;
  char local_23;
  char local_22;
  undefined1 local_21;
  int local_20;
  int local_1c;
  int local_18;
  int local_14;
  FILE *local_10;
  
  local_2b = *param_1 + -0x21;
  local_22 = (param_1[0x1a] + '\x06') * -2;
  local_2a = param_1[1] + -0x20;
  local_23 = param_1[8] + -7;
  local_29 = param_1[2] + -0x28;
  local_24 = param_1[9] + '\x14';
  local_28 = (param_1[3] + '\x04') * '\x02';
  local_25 = param_1[10] + '\b';
  local_27 = param_1[0xc] + '\x1c';
  local_26 = param_1[0xb] + -0x66;
  local_21 = 0;
  iVar1 = strcmp(&local_2b,s_README_txt_00404060);
  if (iVar1 != 0) {
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  local_10 = fopen(&local_2b,"rb");
  if (local_10 == (FILE *)0x0) {
    perror("fopen");
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  fread(&local_2c,1,1,local_10);
  local_2f = FUN_0040129c((int)(char)(-2 - param_1[5] / '\x02'));
  local_2e = FUN_0040129c((int)(char)(param_1[6] + '\x04'));
  local_2d = 0;
  lVar2 = strtol(&local_2f,(char **)0x0,0x10);
  local_14 = (int)lVar2;
  fread(&local_2c,1,1,local_10);
  local_32 = FUN_0040129c((int)(char)(param_1[7] + -0x2b));
  local_31 = FUN_0040129c((int)(char)(param_1[0x19] + -0x31));
  local_30 = 0;
  lVar2 = strtol(&local_32,(char **)0x0,0x10);
  local_18 = (int)lVar2;
  fread(&local_2c,1,1,local_10);
  local_35 = FUN_0040129c((int)(char)(param_1[0x18] + '\x05'));
  local_34 = FUN_0040129c((int)(char)('\b' - param_1[0x17] / '\x02'));
  local_33 = 0;
  lVar2 = strtol(&local_35,(char **)0x0,0x10);
  local_1c = (int)lVar2;
  fread(&local_2c,1,1,local_10);
  local_38 = FUN_0040129c((int)(char)(param_1[0x16] + -0xf));
  local_37 = FUN_0040129c((int)(char)(param_1[0x15] + -0x3d));
  local_36 = 0;
  lVar2 = strtol(&local_38,(char **)0x0,0x10);
  local_20 = (int)lVar2;
  if ((((local_1c == 0x61) && (local_18 == 0x34)) && (local_14 == 0x57)) && (local_20 == 0x29)) {
    printf("You have entered the flag");
  }
  return;
}


// Function: FUN_00401729

void FUN_00401729(char *param_1)

{
  FUN_004012df(param_1,5);
  FUN_004012df(param_1,6);
  if (param_1[0xb] == 'o') {
    FUN_004012df(param_1,0xd);
    if (param_1[0xe] == 'R') {
      FUN_004012df(param_1,3);
      FUN_004012df(param_1,0x18);
      if ((*param_1 == -0x65) && ((byte)(param_1[0x1a] + 0x8dU) < 5)) {
        FUN_004012df(param_1,10);
        if ((param_1[8] == 'Y') && ((param_1[0xb] == 'Y' && ((byte)(param_1[0xc] + 0x8cU) < 4)))) {
          FUN_004012df(param_1,7);
          if ((param_1[0x14] == -0x4b) && (param_1[0xd] == 's')) {
            FUN_004013fd(param_1);
          }
        }
      }
    }
  }
  return;
}


// Function: FUN_00401850

undefined8 FUN_00401850(void)

{
  size_t sVar1;
  char local_28 [27];
  undefined1 local_d;
  
  printf("Please make a compatible password: ");
  __isoc99_scanf("%27[^\n]",local_28);
  local_d = 0;
  sVar1 = strlen(local_28);
  if (sVar1 == 0x1b) {
    FUN_00401729(local_28);
  }
  return 0;
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

