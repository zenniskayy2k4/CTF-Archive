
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
            (FUN_001016d0,param_2,&stack0x00000008,0,0,param_1,auStack_8);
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
  if (DAT_00104088 == '\0') {
    if (PTR___cxa_finalize_00103fe0 != (undefined *)0x0) {
      (*(code *)PTR___cxa_finalize_00103fe0)(PTR_LOOP_00104058);
    }
    FUN_00101100();
    DAT_00104088 = 1;
    return;
  }
  return;
}


// Function: FUN_001011c9

uint FUN_001011c9(int param_1)

{
  return param_1 << 3 ^ param_1 * 0x1f + 0x11U ^ 0xffffffa5;
}


// Function: _INIT_1

void _INIT_1(void)

{
  byte bVar1;
  byte bVar2;
  int local_14;
  
  for (local_14 = 0; local_14 < 100; local_14 = local_14 + 1) {
    bVar1 = (&DAT_00102020)[local_14];
    bVar2 = FUN_001011c9(local_14);
    (&DAT_001040a0)[local_14] = bVar1 ^ bVar2;
  }
  return;
}


// Function: FUN_0010123f

undefined1 FUN_0010123f(int param_1,int param_2)

{
  return (&DAT_001040a0)[param_2 + param_1 * 10];
}


// Function: FUN_0010126b

uint FUN_0010126b(byte *param_1)

{
  uint uVar1;
  byte *local_20;
  uint local_c;
  
  local_c = 0xdeadbeef;
  for (local_20 = param_1; *local_20 != 0; local_20 = local_20 + 1) {
    local_c = ((local_c ^ *local_20) << 0xd | local_c >> 0x13) * 0x45d9f3b;
  }
  uVar1 = (local_c ^ local_c >> 0x10) * -0x7a143595;
  return uVar1 ^ uVar1 >> 0xd;
}


// Function: _INIT_2

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void _INIT_2(void)

{
  memset(&DAT_00104120,0,0xc00);
  _DAT_001044c8 = 0xffffffff;
  _DAT_001044cc = 0;
  DAT_001044d0 = 0xa2;
  DAT_001044d1 = 0xa7;
  DAT_001044d2 = 1;
  _DAT_00104504 = 1;
  _DAT_00104508 = 0;
  DAT_0010450c = 0x8c;
  DAT_0010450d = 0x89;
  DAT_0010450e = 1;
  _DAT_0010445c = 0;
  _DAT_00104460 = 1;
  DAT_00104464 = 0xe9;
  DAT_00104465 = 0xe3;
  DAT_00104466 = 1;
  _DAT_00104534 = 0;
  _DAT_00104538 = 0xffffffff;
  DAT_0010453c = 0x69;
  DAT_0010453d = 99;
  DAT_0010453e = 1;
  _DAT_00104648 = 1;
  _DAT_0010464c = 0;
  DAT_00104650 = 0x11;
  DAT_00104651 = 0x22;
  DAT_00104652 = 0;
  _DAT_00104684 = 0xffffffff;
  _DAT_00104688 = 0;
  DAT_0010468c = 0x33;
  DAT_0010468d = 0x44;
  DAT_0010468e = 0;
  _DAT_001045dc = 0;
  _DAT_001045e0 = 0xffffffff;
  DAT_001045e4 = 0x55;
  DAT_001045e5 = 0x66;
  DAT_001045e6 = 0;
  _DAT_001046b4 = 0;
  _DAT_001046b8 = 1;
  DAT_001046bc = 0x77;
  DAT_001046bd = 0x88;
  DAT_001046be = 0;
  _DAT_00104d20 = 1;
  return;
}


// Function: FUN_00101444

bool FUN_00101444(byte *param_1)

{
  byte bVar1;
  undefined4 uVar2;
  byte bVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  bool bVar8;
  uint local_30;
  uint local_2c;
  byte *local_20;
  int local_14;
  int iStack_10;
  byte local_c;
  byte bStack_b;
  char cStack_a;
  
  local_30 = 0;
  local_2c = 0;
  local_20 = param_1;
  while( true ) {
    if (*local_20 == 0) {
      if ((local_30 == 9) && (local_2c == 9)) {
        iVar7 = FUN_0010126b(param_1);
        bVar8 = iVar7 == -0x7945adf4;
      }
      else {
        bVar8 = false;
      }
      return bVar8;
    }
    bVar1 = *local_20;
    uVar2 = *(undefined4 *)(&DAT_00104128 + (long)(int)(uint)bVar1 * 0xc);
    local_c = (byte)uVar2;
    bStack_b = (byte)((uint)uVar2 >> 8);
    cStack_a = (char)((uint)uVar2 >> 0x10);
    if (cStack_a == '\0') break;
    local_14 = (int)*(undefined8 *)(&DAT_00104120 + (long)(int)(uint)bVar1 * 0xc);
    uVar5 = local_30 + local_14;
    iStack_10 = (int)((ulong)*(undefined8 *)(&DAT_00104120 + (long)(int)(uint)bVar1 * 0xc) >> 0x20);
    uVar6 = local_2c + iStack_10;
    if ((9 < uVar5) || (9 < uVar6)) {
      return false;
    }
    bVar3 = FUN_0010123f(local_30,local_2c);
    bVar4 = FUN_0010123f(uVar5,uVar6);
    if ((bVar4 & (bVar1 * 'k' ^ bStack_b ^ 0x3c)) == 0 &&
        (bVar3 & (bVar1 * 'k' ^ local_c ^ 0x3c)) == 0) {
      return false;
    }
    local_20 = local_20 + 1;
    local_30 = uVar5;
    local_2c = uVar6;
  }
  return false;
}


// Function: FUN_001015a1

void FUN_001015a1(void)

{
  setvbuf(stdin,(char *)0x0,2,0);
  setvbuf(stdout,(char *)0x0,2,0);
  setvbuf(stderr,(char *)0x0,2,0);
  return;
}


// Function: FUN_00101602

void FUN_00101602(char *param_1,char *param_2)

{
  char cVar1;
  int iVar2;
  uint local_1c;
  char *local_18;
  char *local_10;
  
  iVar2 = sprintf(param_2,"EHAX{");
  local_18 = param_2 + iVar2;
  local_10 = param_1;
  while (*local_10 != '\0') {
    cVar1 = *local_10;
    local_1c = 0;
    for (; cVar1 == *local_10; local_10 = local_10 + 1) {
      local_1c = local_1c + 1;
    }
    if ((int)local_1c < 2) {
      *local_18 = cVar1;
      local_18 = local_18 + 1;
    }
    else {
      iVar2 = sprintf(local_18,"%d%c",(ulong)local_1c,(ulong)(uint)(int)cVar1);
      local_18 = local_18 + iVar2;
    }
  }
  *local_18 = '}';
  local_18[1] = '\0';
  return;
}


// Function: FUN_001016d0

undefined8 FUN_001016d0(void)

{
  int iVar1;
  ssize_t sVar2;
  undefined8 uVar3;
  size_t sVar4;
  long in_FS_OFFSET;
  char local_158 [64];
  undefined1 local_118 [264];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  FUN_001015a1();
  printf("Are you a pathfinder?\n[y/n]: ");
  fflush(stdout);
  sVar2 = read(0,local_158,1);
  if ((int)sVar2 == 0) {
    puts("No input?");
    fflush(stdout);
    uVar3 = 1;
  }
  else {
    do {
      iVar1 = getchar();
    } while (iVar1 != 10);
    if (local_158[0] == 'n') {
      puts("Understandable. See you again, maybe..");
      fflush(stdout);
      uVar3 = 1;
    }
    else if (local_158[0] == 'y') {
      printf("Ok, tell me the best path: ");
      fflush(stdout);
      memset(local_158,0,0x40);
      sVar2 = read(0,local_158,0x40);
      if ((int)sVar2 == 0) {
        puts("Where dat path tho?");
        fflush(stdout);
        uVar3 = 1;
      }
      else {
        sVar4 = strcspn(local_158,"\n");
        local_158[sVar4] = '\0';
        iVar1 = FUN_00101444(local_158);
        if (iVar1 == 0) {
          puts("Better luck next time.");
          fflush(stdout);
          uVar3 = 1;
        }
        else {
          FUN_00101602(local_158,local_118);
          printf("You have what it takes. Flag: %s\nBye.\n",local_118);
          fflush(stdout);
          uVar3 = 0;
        }
      }
    }
    else {
      puts("Invalid option");
      fflush(stdout);
      uVar3 = 1;
    }
  }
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

