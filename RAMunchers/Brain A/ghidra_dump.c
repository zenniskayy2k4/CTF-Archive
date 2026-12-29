
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00103fd0 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00103fd0)();
  }
  return;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00103ff8)();
  return;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fc0)
            (FUN_00101592,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00101100

/* WARNING: Removing unreachable block (ram,0x00101113) */
/* WARNING: Removing unreachable block (ram,0x0010111f) */

void FUN_00101100(void)

{
  return;
}


// Function: FUN_00101130

/* WARNING: Removing unreachable block (ram,0x00101154) */
/* WARNING: Removing unreachable block (ram,0x00101160) */

void FUN_00101130(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00104058 == '\0') {
    if (PTR___cxa_finalize_00103fe0 != (undefined *)0x0) {
      __cxa_finalize(PTR_LOOP_00104050);
    }
    FUN_00101100();
    DAT_00104058 = 1;
    return;
  }
  return;
}


// Function: FUN_001011b9

uint FUN_001011b9(ushort param_1,byte param_2)

{
  return (int)(uint)param_1 >> (0x10 - param_2 % 0x10 & 0x1f) | (uint)param_1 << param_2 % 0x10;
}


// Function: FUN_0010120c

uint FUN_0010120c(byte param_1,byte param_2)

{
  return (int)(uint)param_1 >> (8 - param_2 % 8 & 0x1f) | (uint)param_1 << param_2 % 8;
}


// Function: FUN_0010125e

/* WARNING: Removing unreachable block (ram,0x00101398) */
/* WARNING: Removing unreachable block (ram,0x001013a6) */

undefined8 FUN_0010125e(undefined2 *param_1)

{
  short sVar1;
  ushort uVar2;
  ushort uVar3;
  ushort uVar4;
  ushort uVar5;
  byte local_a;
  
  sVar1 = FUN_001011b9(*param_1,4);
  if (sVar1 == 1) {
    uVar2 = FUN_001011b9(*param_1,2);
    uVar3 = FUN_001011b9(param_1[1],6);
    uVar4 = FUN_001011b9(*(undefined1 *)(param_1 + 2),10);
    uVar5 = FUN_001011b9(*(undefined1 *)((long)param_1 + 5),0xe);
    if ((ushort)(uVar2 ^ uVar3 ^ uVar4 ^ uVar5) == param_1[3]) {
      for (local_a = 0; local_a < *(byte *)(param_1 + 2); local_a = local_a + 1) {
      }
    }
  }
  return 0xffffffff;
}


// Function: FUN_001013ac

void FUN_001013ac(long param_1)

{
  byte bVar1;
  int iVar2;
  size_t sVar3;
  undefined8 local_48;
  undefined8 local_40;
  undefined8 local_38;
  undefined8 local_30;
  uint local_1c;
  char *local_18;
  uint local_c;
  
  local_18 = "GibsonBrainCell";
  local_48 = 0x6df5a19feffabd0f;
  local_40 = 0xa369e82075dcb900;
  local_38 = 0xb09c48e67bcdc469;
  local_30 = 0xb4d18dc62b0ddc69;
  iVar2 = strncmp((char *)(param_1 + 8),"GibsonBrainCell",0x20);
  if (iVar2 == 0) {
    sVar3 = strlen(local_18);
    local_1c = (uint)sVar3;
    for (local_c = 0; (int)local_c < 0x20; local_c = local_c + 1) {
      bVar1 = FUN_0010120c(local_18[local_c % local_1c],(int)local_c % 8 & 0xff);
      *(byte *)(param_1 + 0x28 + (long)(int)local_c) =
           *(byte *)(param_1 + 0x28 + (long)(int)local_c) ^ bVar1;
    }
    iVar2 = memcmp((void *)(param_1 + 0x28),&local_48,0x20);
    DAT_0010405c = iVar2 == 0;
  }
  return;
}


// Function: FUN_001014cc

void FUN_001014cc(long param_1)

{
  int iVar1;
  
  if (DAT_0010405c == '\x01') {
    iVar1 = strcmp((char *)(param_1 + 8),"GIZ_ME_FLAG_PLZ!");
    if (iVar1 == 0) {
      iVar1 = open("/flag.txt",0);
      sendfile(1,iVar1,(off_t *)0x0,0x80);
    }
  }
  return;
}


// Function: FUN_00101538

void FUN_00101538(undefined8 param_1)

{
  if (DAT_0010405a == 1) {
    FUN_001013ac(param_1);
  }
  else if (DAT_0010405a == 2) {
    FUN_001014cc(param_1);
  }
  return;
}


// Function: FUN_00101578

void FUN_00101578(long param_1)

{
  DAT_0010405a = *(undefined2 *)(param_1 + 8);
  return;
}


// Function: FUN_00101592

void FUN_00101592(void)

{
  undefined1 local_118 [270];
  short local_a;
  
  puts("Connection Established");
  puts("Welcome to the \'neural\' network");
  do {
    while( true ) {
      do {
        memset(local_118,0,0x100);
        read(0,local_118,0x100);
        local_a = FUN_0010125e(local_118);
      } while (local_a < 0);
      if (local_a != 1) break;
      FUN_00101538(local_118);
    }
    if (local_a == 2) {
      FUN_00101578(local_118);
    }
  } while( true );
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

