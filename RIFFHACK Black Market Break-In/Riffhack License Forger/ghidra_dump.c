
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
  (*(code *)PTR_00103f90)();
  return;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fd8)
            (FUN_001019b0,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00101170

/* WARNING: Removing unreachable block (ram,0x00101183) */
/* WARNING: Removing unreachable block (ram,0x0010118f) */

void FUN_00101170(void)

{
  return;
}


// Function: FUN_001011a0

/* WARNING: Removing unreachable block (ram,0x001011c4) */
/* WARNING: Removing unreachable block (ram,0x001011d0) */

void FUN_001011a0(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00104028 == '\0') {
    if (PTR___cxa_finalize_00103ff8 != (undefined *)0x0) {
      __cxa_finalize(PTR_LOOP_00104008);
    }
    FUN_00101170();
    DAT_00104028 = 1;
    return;
  }
  return;
}


// Function: FUN_00101229

void FUN_00101229(char *param_1)

{
  size_t sVar1;
  
  sVar1 = strlen(param_1);
  if ((sVar1 != 0) && (param_1[sVar1 - 1] == '\n')) {
    param_1[sVar1 - 1] = '\0';
  }
  return;
}


// Function: FUN_0010127b

undefined8 FUN_0010127b(char *param_1)

{
  size_t sVar1;
  undefined8 uVar2;
  
  sVar1 = strlen(param_1);
  if (sVar1 == 0x14) {
    if (((*param_1 == 'R') && (param_1[1] == (char)(*param_1 + -10))) && (param_1[2] == '-')) {
      if ((param_1[8] == param_1[2]) && (param_1[0xd] == param_1[2])) {
        if ((param_1[3] == 'T') && ((param_1[4] == 'R' && (param_1[7] == 'L')))) {
          uVar2 = 1;
        }
        else {
          uVar2 = 0;
        }
      }
      else {
        uVar2 = 0;
      }
    }
    else {
      uVar2 = 0;
    }
  }
  else {
    uVar2 = 0;
  }
  return uVar2;
}


// Function: FUN_0010135c

undefined8 FUN_0010135c(long param_1)

{
  undefined8 uVar1;
  int local_14;
  ulong local_10;
  
  if ((*(byte *)(param_1 + 7) ^ *(byte *)(param_1 + 3)) == 0x18) {
    if ((uint)*(byte *)(param_1 + 6) + (uint)*(byte *)(param_1 + 4) + (uint)*(byte *)(param_1 + 5)
        == 0xdc) {
      if ((*(char *)(param_1 + 5) == 'I') && (*(char *)(param_1 + 6) == 'A')) {
        if ((*(char *)(param_1 + 6) + 0x13 == (int)*(char *)(param_1 + 3)) &&
           (*(char *)(param_1 + 4) + -9 == (int)*(char *)(param_1 + 5))) {
          local_14 = 0;
          for (local_10 = 9; local_10 < 0xd; local_10 = local_10 + 1) {
            if ((*(char *)(local_10 + param_1) < '0') || ('9' < *(char *)(local_10 + param_1))) {
              return 0;
            }
            local_14 = *(char *)(local_10 + param_1) + -0x30 + local_14 * 10;
          }
          if (local_14 == 0x7ea) {
            if ((((*(char *)(param_1 + 0xe) == 'O') && (*(char *)(param_1 + 0xf) == 'P')) &&
                (*(char *)(param_1 + 0x10) == 'E')) && (*(char *)(param_1 + 0x11) == 'N')) {
              if ((*(byte *)(param_1 + 0x11) ^ *(byte *)(param_1 + 0xe)) == 1) {
                if ((uint)*(byte *)(param_1 + 0x13) +
                    (uint)*(byte *)(param_1 + 0xe) + (uint)*(byte *)(param_1 + 0xf) +
                    (uint)*(byte *)(param_1 + 0x10) + (uint)*(byte *)(param_1 + 0x11) +
                    (uint)*(byte *)(param_1 + 0x12) == 0x174) {
                  if ((*(char *)(param_1 + 0x12) == '!') &&
                     (*(char *)(param_1 + 0x13) == *(char *)(param_1 + 0x12))) {
                    uVar1 = 1;
                  }
                  else {
                    uVar1 = 0;
                  }
                }
                else {
                  uVar1 = 0;
                }
              }
              else {
                uVar1 = 0;
              }
            }
            else {
              uVar1 = 0;
            }
          }
          else {
            uVar1 = 0;
          }
        }
        else {
          uVar1 = 0;
        }
      }
      else {
        uVar1 = 0;
      }
    }
    else {
      uVar1 = 0;
    }
  }
  else {
    uVar1 = 0;
  }
  return uVar1;
}


// Function: FUN_001015d9

uint FUN_001015d9(long param_1)

{
  undefined4 local_14;
  undefined8 local_10;
  
  local_14 = 0x8f31a5;
  for (local_10 = 0; local_10 < 0x14; local_10 = local_10 + 1) {
    local_14 = local_14 ^ (int)local_10 * 0x45 + (uint)*(byte *)(local_10 + param_1) & 0xff;
    local_14 = local_14 * 0x20003260 | local_14 * 0x1000193 >> 0x1b;
  }
  return local_14;
}


// Function: FUN_00101637

bool FUN_00101637(undefined8 param_1)

{
  int iVar1;
  
  iVar1 = FUN_001015d9(param_1);
  return iVar1 == -0x3899d5a9;
}


// Function: FUN_00101660

void FUN_00101660(long param_1,long param_2)

{
  uint uVar1;
  ulong local_10;
  
  uVar1 = FUN_001015d9(param_1);
  for (local_10 = 0; local_10 < 0xd; local_10 = local_10 + 1) {
    *(byte *)(local_10 + param_2) =
         (&DAT_00102020)[local_10] ^
         (char)local_10 * '\r' + 0x41U ^
         *(byte *)(param_1 + (local_10 * 7 + 3) % 0x14) ^
         (byte)(uVar1 >> (sbyte)(((uint)local_10 & 3) << 3));
  }
  *(undefined1 *)(param_2 + 0xd) = 0;
  return;
}


// Function: FUN_00101747

void FUN_00101747(long param_1,long param_2)

{
  uint uVar1;
  long in_FS_OFFSET;
  ulong local_40;
  byte local_38 [37];
  undefined1 local_13;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  uVar1 = FUN_001015d9(param_1);
  for (local_40 = 0; local_40 < 0x25; local_40 = local_40 + 1) {
    local_38[local_40] =
         (&DAT_00102040)[local_40] ^
         (char)local_40 * '\a' + 0x19U ^
         *(byte *)(param_1 + (local_40 * 5 + 1) % 0x14) ^
         *(byte *)(param_2 + (local_40 * 3 + 2) % 0xd) ^
         (byte)(uVar1 >> (sbyte)(((uint)local_40 & 3) << 3));
  }
  local_13 = 0;
  puts("paid builder receipt unlocked:");
  puts((char *)local_38);
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: FUN_001018a8

undefined8 FUN_001018a8(char *param_1)

{
  int iVar1;
  undefined8 uVar2;
  long in_FS_OFFSET;
  ulong local_40;
  byte local_38 [29];
  undefined1 local_1b;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  iVar1 = strncmp(param_1,"RH-DEMO-",8);
  if (iVar1 == 0) {
    for (local_40 = 0; local_40 < 0x1d; local_40 = local_40 + 1) {
      local_38[local_40] =
           (&DAT_00102070)[local_40] ^ (char)local_40 * '\t' + "RH-DEMO-TRIAL"[local_40 % 0xd];
    }
    local_1b = 0;
    puts("demo license accepted. decrypted trial receipt:");
    puts((char *)local_38);
    uVar2 = 1;
  }
  else {
    uVar2 = 0;
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar2;
}


// Function: FUN_001019b0

undefined8 FUN_001019b0(void)

{
  int iVar1;
  char *pcVar2;
  undefined8 uVar3;
  long in_FS_OFFSET;
  char local_e6 [14];
  char local_d8 [96];
  char local_78 [104];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  setvbuf(stdout,(char *)0x0,2,0);
  puts("riffhack license forger // paid builder unlock");
  puts("vendor: riffhack-labs");
  puts("enter activation key to unlock the builder");
  printf("license> ");
  pcVar2 = fgets(local_d8,0x60,stdin);
  if (pcVar2 == (char *)0x0) {
    puts("no key supplied.");
    uVar3 = 1;
  }
  else {
    FUN_00101229(local_d8);
    iVar1 = FUN_001018a8(local_d8);
    if (iVar1 == 0) {
      iVar1 = FUN_0010127b(local_d8);
      if (iVar1 != 0) {
        iVar1 = FUN_0010135c(local_d8);
        if (iVar1 != 0) {
          iVar1 = FUN_00101637(local_d8);
          if (iVar1 != 0) {
            FUN_00101660(local_d8,local_e6);
            puts("stage one accepted. builder secret recovered:");
            puts(local_e6);
            printf("builder secret> ");
            pcVar2 = fgets(local_78,0x60,stdin);
            if (pcVar2 == (char *)0x0) {
              puts("secret missing.");
              uVar3 = 1;
            }
            else {
              FUN_00101229(local_78);
              iVar1 = strcmp(local_78,local_e6);
              if (iVar1 == 0) {
                FUN_00101747(local_d8,local_e6);
                uVar3 = 0;
              }
              else {
                puts("receipt decryptor refused the supplied secret.");
                uVar3 = 1;
              }
            }
            goto LAB_00101bbc;
          }
        }
      }
      puts("activation failed. trial mode stays locked.");
      uVar3 = 1;
    }
    else {
      uVar3 = 0;
    }
  }
LAB_00101bbc:
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar3;
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

