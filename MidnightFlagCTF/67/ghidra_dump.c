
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
  (*(code *)PTR_00103fc0)();
  return;
}


// Function: FUN_00101080

undefined8 FUN_00101080(int param_1,long param_2)

{
  char *__s;
  int iVar1;
  size_t sVar2;
  
  if (param_1 == 2) {
    __s = *(char **)(param_2 + 8);
    sVar2 = strlen(__s);
    if (sVar2 * -0x5555555555555555 < 0x5555555555555556) {
      iVar1 = FUN_00101200(__s);
      if (iVar1 == 0) {
        puts(&DAT_0010207a);
      }
      else {
        puts(&DAT_0010206c);
      }
      return 0;
    }
    puts("Taille invalide.");
  }
  else {
    puts("Usage: ./vm <flag>");
  }
  return 1;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fd8)
            (FUN_00101080,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00101140

/* WARNING: Removing unreachable block (ram,0x00101153) */
/* WARNING: Removing unreachable block (ram,0x0010115f) */

void FUN_00101140(void)

{
  return;
}


// Function: FUN_00101170

/* WARNING: Removing unreachable block (ram,0x00101194) */
/* WARNING: Removing unreachable block (ram,0x001011a0) */

void FUN_00101170(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_0021cc5a == '\0') {
    if (PTR___cxa_finalize_00103ff8 != (undefined *)0x0) {
      __cxa_finalize(PTR_LOOP_00104008);
    }
    FUN_00101140();
    DAT_0021cc5a = 1;
    return;
  }
  return;
}


// Function: FUN_00101200

bool FUN_00101200(long param_1,ulong param_2)

{
  byte bVar1;
  ulong uVar2;
  uint uVar3;
  int iVar4;
  uint uVar6;
  uint uVar7;
  int iVar8;
  ulong uVar5;
  
  uVar3 = 0;
  iVar8 = 0;
  uVar6 = 0xdeadbeef;
  uVar5 = 0;
  uVar7 = 0;
  do {
    iVar4 = (int)uVar5;
    uVar2 = (ulong)(iVar4 + 1);
    bVar1 = (&DAT_00104020)[uVar5] ^ 0x7a;
    if (0x20 < bVar1) {
      return (&DAT_00104020)[uVar5] == 0x85;
    }
    if (bVar1 < 0x10) {
      return false;
    }
    uVar5 = uVar2;
    switch(bVar1) {
    case 0x10:
      uVar2 = (ulong)(iVar8 * 3);
      if (param_2 <= uVar2) {
        return false;
      }
      iVar8 = iVar8 + 1;
      uVar3 = ((uint)*(byte *)(param_1 + uVar2) << 0x10 | (uint)*(byte *)(param_1 + 2 + uVar2) |
              (uint)*(byte *)(param_1 + 1 + uVar2) << 8) ^ uVar6;
      uVar7 = uVar3;
      break;
    case 0x11:
      uVar3 = uVar3 ^ uVar3 << 0xd;
      break;
    case 0x12:
      uVar3 = uVar3 ^ uVar3 >> 0x11;
      break;
    case 0x13:
      uVar3 = uVar3 ^ uVar3 << 5;
      break;
    case 0x14:
      uVar3 = uVar3 * 0x2545f491;
      break;
    case 0x15:
      uVar6 = uVar3 ^ uVar7;
      break;
    default:
      goto switchD_00101255_caseD_16;
    case 0x20:
      uVar5 = (ulong)(iVar4 + 5);
      if (uVar6 != (((byte)(&DAT_00104020)[iVar4 + 4] ^ 0x7a) << 0x18 |
                   (uint)((&DAT_00104020)[uVar2] ^ 0x7a) |
                   (uint)((&DAT_00104020)[iVar4 + 3] ^ 0x7a) << 0x10 |
                   (uint)((&DAT_00104020)[iVar4 + 2] ^ 0x7a) << 8)) {
switchD_00101255_caseD_16:
        return false;
      }
    }
  } while( true );
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

