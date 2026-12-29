
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00103ff0 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00103ff0)();
  }
  return;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00103f60)();
  return;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fe0)
            (FUN_0010165a,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00101230

/* WARNING: Removing unreachable block (ram,0x00101243) */
/* WARNING: Removing unreachable block (ram,0x0010124f) */

void FUN_00101230(void)

{
  return;
}


// Function: FUN_00101260

/* WARNING: Removing unreachable block (ram,0x00101284) */
/* WARNING: Removing unreachable block (ram,0x00101290) */

void FUN_00101260(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00104066 == '\0') {
    if (PTR___cxa_finalize_00103fd8 != (undefined *)0x0) {
      __cxa_finalize(PTR_LOOP_00104008);
    }
    FUN_00101230();
    DAT_00104066 = 1;
    return;
  }
  return;
}


// Function: FUN_001012ea

void FUN_001012ea(undefined8 *param_1)

{
  *param_1 = 0;
  param_1[1] = 0;
  param_1[2] = 0;
  *(undefined1 *)(param_1 + 3) = 0;
  *(undefined1 *)((long)param_1 + 0x19) = 0;
  return;
}


// Function: FUN_0010132c

void FUN_0010132c(undefined8 *param_1)

{
  *param_1 = 0;
  return;
}


// Function: FUN_00101346

void FUN_00101346(long *param_1,long param_2)

{
  char cVar1;
  char cVar2;
  long local_18;
  long local_10;
  
  local_18 = *param_1;
  local_10 = 0;
  cVar1 = FUN_001017a6(param_2);
  while( true ) {
    while( true ) {
      if (local_18 == 0) {
        FUN_00101828(param_2,local_10);
        if (local_10 == 0) {
          *param_1 = param_2;
        }
        else {
          cVar2 = FUN_001017a6(local_10);
          if (cVar1 < cVar2) {
            FUN_00101846(local_10,param_2);
          }
          else {
            FUN_00101866(local_10,param_2);
          }
        }
        printf(&DAT_00102013);
        return;
      }
      local_10 = local_18;
      cVar2 = FUN_001017a6(local_18);
      if (cVar2 <= cVar1) break;
      printf(&DAT_00102004);
      local_18 = FUN_001017bc(local_18);
    }
    if (cVar1 <= cVar2) break;
    printf(&DAT_00102009);
    local_18 = FUN_001017d2(local_18);
  }
  printf(&DAT_0010200e);
  return;
}


// Function: FUN_00101495

undefined8 FUN_00101495(long param_1,ulong param_2)

{
  bool bVar1;
  uint local_10;
  int local_c;
  
  local_10 = 0;
  do {
    if (param_2 <= (ulong)(long)(int)local_10) {
      return 1;
    }
    bVar1 = false;
    for (local_c = 0; local_c < 0x45; local_c = local_c + 1) {
      if (*(char *)(param_1 + (int)local_10) == s_0123456789abcdefghijklmnopqrstuv_00104020[local_c]
         ) {
        bVar1 = true;
        break;
      }
    }
    if (!bVar1) {
      printf("%d\n",(ulong)local_10);
      return 0;
    }
    local_10 = local_10 + 1;
  } while( true );
}


// Function: FUN_00101543

void FUN_00101543(char *param_1)

{
  puts(param_1);
                    /* WARNING: Subroutine does not return */
  exit(-1);
}


// Function: FUN_00101569

void FUN_00101569(long param_1,ulong param_2)

{
  int iVar1;
  void *pvVar2;
  long in_FS_OFFSET;
  int local_38;
  undefined1 local_30 [8];
  void *local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  FUN_0010132c(local_30);
  iVar1 = rand();
  for (local_38 = 0; (ulong)(long)local_38 < param_2; local_38 = local_38 + 1) {
    pvVar2 = operator_new(0x20);
    FUN_001012ea(pvVar2);
    local_28 = pvVar2;
    FUN_001017e8(pvVar2,(int)(char)(*(byte *)(param_1 + local_38) ^ (byte)iVar1));
    FUN_00101808(local_28,(int)*(char *)(param_1 + local_38));
    FUN_00101346(local_30,local_28);
  }
  putchar(10);
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: FUN_0010165a

undefined8 FUN_0010165a(int param_1,long param_2)

{
  char cVar1;
  time_t tVar2;
  FILE *__stream;
  ulong __n;
  void *__ptr;
  size_t sVar3;
  
  tVar2 = time((time_t *)0x0);
  srand((uint)tVar2);
  if (param_1 != 2) {
    FUN_00101543("Usage: ./forest <filename>");
  }
  __stream = fopen(*(char **)(param_2 + 8),"r");
  if (__stream == (FILE *)0x0) {
    FUN_00101543("file open error");
  }
  fseek(__stream,0,2);
  __n = ftell(__stream);
  fseek(__stream,0,0);
  __ptr = operator_new__(__n);
  if (__ptr == (void *)0x0) {
    FUN_00101543("memory allocation error");
  }
  sVar3 = fread(__ptr,1,__n,__stream);
  if (sVar3 != __n) {
    puts("read error");
  }
  cVar1 = FUN_00101495(__ptr,sVar3);
  if (cVar1 != '\x01') {
    FUN_00101543("charset check fail");
  }
  FUN_00101569(__ptr,__n);
  return 0;
}


// Function: FUN_001017a6

undefined1 FUN_001017a6(long param_1)

{
  return *(undefined1 *)(param_1 + 0x18);
}


// Function: FUN_001017bc

undefined8 FUN_001017bc(long param_1)

{
  return *(undefined8 *)(param_1 + 8);
}


// Function: FUN_001017d2

undefined8 FUN_001017d2(long param_1)

{
  return *(undefined8 *)(param_1 + 0x10);
}


// Function: FUN_001017e8

void FUN_001017e8(long param_1,undefined1 param_2)

{
  *(undefined1 *)(param_1 + 0x18) = param_2;
  return;
}


// Function: FUN_00101808

void FUN_00101808(long param_1,undefined1 param_2)

{
  *(undefined1 *)(param_1 + 0x19) = param_2;
  return;
}


// Function: FUN_00101828

void FUN_00101828(undefined8 *param_1,undefined8 param_2)

{
  *param_1 = param_2;
  return;
}


// Function: FUN_00101846

void FUN_00101846(long param_1,undefined8 param_2)

{
  *(undefined8 *)(param_1 + 8) = param_2;
  return;
}


// Function: FUN_00101866

void FUN_00101866(long param_1,undefined8 param_2)

{
  *(undefined8 *)(param_1 + 0x10) = param_2;
  return;
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

