
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00403ff8 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00403ff8)();
  }
  return;
}


// Function: FUN_00401020

void FUN_00401020(void)

{
  (*(code *)PTR_00404010)();
  return;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00403ff0)
            (FUN_004012e4,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_004010f0

void FUN_004010f0(void)

{
  return;
}


// Function: FUN_00401100

/* WARNING: Removing unreachable block (ram,0x0040110d) */
/* WARNING: Removing unreachable block (ram,0x00401117) */

void FUN_00401100(void)

{
  return;
}


// Function: FUN_00401130

/* WARNING: Removing unreachable block (ram,0x0040114f) */
/* WARNING: Removing unreachable block (ram,0x00401159) */

void FUN_00401130(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00404088 == '\0') {
    FUN_00401100();
    DAT_00404088 = 1;
    return;
  }
  return;
}


// Function: FUN_004011a6

void FUN_004011a6(void)

{
  FILE *__stream;
  char acStack_98 [136];
  
  __stream = fopen("/app/flag.txt","r");
  if (__stream == (FILE *)0x0) {
    puts("flag file missing");
  }
  else {
    fgets(acStack_98,0x80,__stream);
    fclose(__stream);
    puts(acStack_98);
  }
  return;
}


// Function: FUN_00401205

void FUN_00401205(ushort *param_1)

{
  ushort uVar1;
  char *pcVar2;
  long lVar3;
  char acStack_28 [32];
  
  printf("  Monthly salary: ");
  fflush(stdout);
  pcVar2 = fgets(acStack_28,0x20,stdin);
  if (pcVar2 != (char *)0x0) {
    lVar3 = strtol(acStack_28,(char **)0x0,10);
    if ((int)lVar3 < 1) {
      puts("  Invalid salary.");
    }
    else {
      uVar1 = (short)lVar3 + *param_1;
      *param_1 = uVar1;
      printf("  Added. Running total: %u\n",(ulong)uVar1);
    }
  }
  return;
}


// Function: FUN_00401287

void FUN_00401287(void)

{
  undefined1 auStack_48 [64];
  
  printf("Report title: ");
  fflush(stdout);
  read(0,auStack_48,0x200);
  printf("\n=== %s ===\n",auStack_48);
  puts("Report generated.");
  return;
}


// Function: FUN_004012e4

undefined8 FUN_004012e4(void)

{
  int iVar1;
  char *pcVar2;
  long lVar3;
  char local_32 [8];
  ushort local_2a [5];
  
  setvbuf(stdout,(char *)0x0,2,0);
  setvbuf(stdin,(char *)0x0,2,0);
  local_2a[0] = 0xfe30;
  puts("BudgetWarden 2.1 -- Payroll Manager");
  puts("-------------------------------------");
  printf("Loaded existing records. Monthly total: $%u\n",0xfe30);
  while( true ) {
    while( true ) {
      puts("\n1. Add employee");
      puts("2. Generate summary report");
      puts("3. Quit");
      printf("> ");
      fflush(stdout);
      pcVar2 = fgets(local_32,8,stdin);
      if (pcVar2 == (char *)0x0) {
        return 0;
      }
      lVar3 = strtol(local_32,(char **)0x0,10);
      iVar1 = (int)lVar3;
      if (iVar1 != 2) break;
      if (local_2a[0] < 1000) {
        FUN_00401287();
      }
      else {
        printf("Monthly payroll ($%u) exceeds budget cap ($%u).\n",(ulong)local_2a[0],1000);
        puts("Lock down the headcount before running reports.");
      }
    }
    if (iVar1 == 3) break;
    if (iVar1 == 1) {
      FUN_00401205(local_2a);
    }
    else {
      puts("Unknown option.");
    }
  }
  puts("Bye.");
  return 0;
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

