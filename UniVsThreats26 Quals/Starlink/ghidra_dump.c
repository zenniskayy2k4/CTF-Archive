
// ==================================================
// Function: _DT_INIT
// ==================================================

void _DT_INIT(void)

{
  if (PTR___gmon_start___00403fe0 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00403fe0)();
  }
  return;
}



// ==================================================
// Function: FUN_00401020
// ==================================================

void FUN_00401020(void)

{
  (*(code *)PTR_00403ff8)();
  return;
}



// ==================================================
// Function: entry
// ==================================================

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00403fd8)
            (FUN_00401add,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}



// ==================================================
// Function: FUN_004011e0
// ==================================================

void FUN_004011e0(void)

{
  return;
}



// ==================================================
// Function: FUN_004011f0
// ==================================================

/* WARNING: Removing unreachable block (ram,0x004011fd) */
/* WARNING: Removing unreachable block (ram,0x00401207) */

void FUN_004011f0(void)

{
  return;
}



// ==================================================
// Function: FUN_00401220
// ==================================================

/* WARNING: Removing unreachable block (ram,0x0040123f) */
/* WARNING: Removing unreachable block (ram,0x00401249) */

void FUN_00401220(void)

{
  return;
}



// ==================================================
// Function: _FINI_0
// ==================================================

void _FINI_0(void)

{
  if (DAT_00404088 == '\0') {
    FUN_004011f0();
    DAT_00404088 = 1;
    return;
  }
  return;
}



// ==================================================
// Function: FUN_00401296
// ==================================================

void FUN_00401296(void)

{
  int iVar1;
  
  do {
    iVar1 = getchar();
    if ((char)iVar1 == '\n') {
      return;
    }
  } while ((char)iVar1 != -1);
  return;
}



// ==================================================
// Function: FUN_004012ba
// ==================================================

int FUN_004012ba(undefined1 *param_1,int param_2)

{
  ssize_t sVar1;
  int local_c;
  
  fflush(stdout);
  sVar1 = read(0,param_1,(long)(param_2 + -1));
  local_c = (int)sVar1;
  if (local_c < 1) {
    *param_1 = 0;
  }
  else {
    param_1[local_c] = 0;
    if (param_1[(long)local_c + -1] == '\n') {
      param_1[(long)local_c + -1] = 0;
      local_c = local_c + -1;
    }
  }
  return local_c;
}



// ==================================================
// Function: FUN_0040134b
// ==================================================

void FUN_0040134b(void)

{
  ssize_t sVar1;
  long in_FS_OFFSET;
  int local_24;
  int local_20;
  int local_1c;
  void *local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_18 = malloc(0x18);
  puts("Add description");
  do {
    while( true ) {
      printf("1.add new description 2.edit description \n>");
      FUN_00401296();
      __isoc99_scanf(&DAT_00402044,&local_20);
      FUN_00401296();
      if (local_20 == 3) {
        if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
          return;
        }
                    /* WARNING: Subroutine does not return */
        __stack_chk_fail();
      }
      if (local_20 < 4) break;
LAB_00401510:
      puts("Invalid");
    }
    if (local_20 == 1) {
      sVar1 = read(0,local_18,0x18);
      local_1c = (int)sVar1;
      if ((local_1c < 1) || (*(char *)((long)local_18 + (long)local_1c + -1) != '\n')) {
        *(undefined1 *)((long)local_18 + (long)local_1c) = 0;
        FUN_00401296();
      }
      else {
        *(undefined1 *)((long)local_18 + (long)local_1c + -1) = 0;
      }
    }
    else {
      if (local_20 != 2) goto LAB_00401510;
      printf("how many characters you need to correct?\n>");
      fflush(stdout);
      __isoc99_scanf(&DAT_00402044,&local_24);
      FUN_00401296();
      puts("i can guess what you add ,i m going to tell after you add");
      fflush(stdout);
      printf("[>] Enter correction: \n>");
      fflush(stdout);
      read(0,(void *)((long)local_18 + (long)local_24),0x18);
      puts(&DAT_004040d0);
    }
  } while( true );
}



// ==================================================
// Function: FUN_0040153b
// ==================================================

void FUN_0040153b(void)

{
  void *pvVar1;
  void *local_18;
  
  pvVar1 = malloc(0x128);
  if (pvVar1 != (void *)0x0) {
    puts("Add a name (max 24):");
    FUN_004012ba(pvVar1,0x19);
    puts("Add content (max 256):");
    FUN_004012ba((long)pvVar1 + 0x19,0x101);
    *(undefined8 *)((long)pvVar1 + 0x120) = 0;
    if (DAT_004040e8 != (void *)0x0) {
      for (local_18 = DAT_004040e8; *(long *)((long)local_18 + 0x120) != 0;
          local_18 = *(void **)((long)local_18 + 0x120)) {
      }
      *(void **)((long)local_18 + 0x120) = pvVar1;
      pvVar1 = DAT_004040e8;
    }
    DAT_004040e8 = pvVar1;
    DAT_004040d8 = DAT_004040d8 + 1;
  }
  return;
}



// ==================================================
// Function: FUN_0040161b
// ==================================================

void FUN_0040161b(void)

{
  bool bVar1;
  int iVar2;
  ssize_t sVar3;
  long in_FS_OFFSET;
  char *local_440;
  char local_438 [32];
  char local_418 [1032];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if (DAT_004040e8 == (char *)0x0) {
    puts("List is empty.");
  }
  else {
    puts("Enter the name you want to update:");
    FUN_004012ba(local_438,0x19);
    bVar1 = false;
    for (local_440 = DAT_004040e8; local_440 != (char *)0x0;
        local_440 = *(char **)(local_440 + 0x120)) {
      iVar2 = strcmp(local_438,local_440);
      if (iVar2 == 0) {
        bVar1 = true;
        break;
      }
    }
    if (bVar1) {
      puts("Give the new content :");
      sVar3 = read(0,local_418,0x400);
      iVar2 = (int)sVar3;
      if (0 < iVar2) {
        if (local_418[iVar2 + -1] == '\n') {
          local_418[iVar2 + -1] = '\0';
        }
        else {
          local_418[iVar2] = '\0';
        }
      }
      strcpy(local_440 + 0x19,local_418);
      puts("Node updated.");
    }
    else {
      puts("Name not found.");
    }
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}



// ==================================================
// Function: FUN_004017ab
// ==================================================

void FUN_004017ab(void)

{
  int local_14;
  void *local_10;
  
  if (DAT_004040e8 != (void *)0x0) {
    if (*(long *)((long)DAT_004040e8 + 0x120) == 0) {
      free(DAT_004040e8);
      DAT_004040e8 = (void *)0x0;
    }
    else {
      local_10 = DAT_004040e8;
      for (local_14 = 0; local_14 != 1; local_14 = local_14 + 1) {
        local_10 = *(void **)((long)local_10 + 0x120);
      }
      free(*(void **)((long)local_10 + 0x120));
      *(undefined8 *)((long)local_10 + 0x120) = 0;
    }
    DAT_004040d8 = DAT_004040d8 + -1;
    puts(">> Automatic Cleanup: Last node deleted.");
  }
  return;
}



// ==================================================
// Function: FUN_00401868
// ==================================================

void FUN_00401868(void)

{
  char *__ptr;
  int iVar1;
  long in_FS_OFFSET;
  char *local_48;
  char *local_40;
  char local_38 [40];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if (DAT_004040e8 != (char *)0x0) {
    puts("Name to delete:");
    FUN_004012ba(local_38,0x19);
    __ptr = DAT_004040e8;
    local_48 = DAT_004040e8;
    local_40 = (char *)0x0;
    iVar1 = strcmp(DAT_004040e8,local_38);
    if (iVar1 == 0) {
      free(__ptr);
      DAT_004040d8 = DAT_004040d8 + -1;
    }
    else {
      for (; local_48 != (char *)0x0; local_48 = *(char **)(local_48 + 0x120)) {
        iVar1 = strcmp(local_48,local_38);
        if (iVar1 == 0) break;
        local_40 = local_48;
      }
      if (local_48 == (char *)0x0) {
        puts("Not found.");
      }
      else {
        *(undefined8 *)(local_40 + 0x120) = *(undefined8 *)(local_48 + 0x120);
        free(local_48);
        DAT_004040d8 = DAT_004040d8 + -1;
      }
    }
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}



// ==================================================
// Function: FUN_0040199a
// ==================================================

void FUN_0040199a(void)

{
  int iVar1;
  long in_FS_OFFSET;
  char local_1a [10];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  do {
    while (2 < DAT_004040d8) {
      puts("\n! WARNING: Memory limit reached !");
      printf("Chance to update before deletion. Update? (y/n): ");
      FUN_004012ba(local_1a,5);
      if ((local_1a[0] == 'y') || (local_1a[0] == 'Y')) {
        FUN_0040161b();
      }
      FUN_004017ab();
    }
    printf("\n1.Create 2.Update 3.Delete 4.Description 5.Exit\n> ");
    FUN_004012ba(local_1a,10);
    iVar1 = atoi(local_1a);
    switch(iVar1) {
    default:
      puts("Invalid.");
      break;
    case 1:
      FUN_0040153b();
      break;
    case 2:
      FUN_0040161b();
      break;
    case 3:
      FUN_00401868();
      break;
    case 4:
      FUN_0040134b();
      break;
    case 5:
      if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
        __stack_chk_fail();
      }
      return;
    }
  } while( true );
}



// ==================================================
// Function: FUN_00401add
// ==================================================

undefined8 FUN_00401add(void)

{
  ssize_t sVar1;
  
  printf("Give a description of what you store \n>");
  sVar1 = read(0,&DAT_004040b0,0x1f);
  (&DAT_004040b0)[(int)sVar1] = 0;
  printf("What is you re favorite number ?\n>");
  __isoc99_scanf(&DAT_004022b3,&DAT_004040a8);
  puts("Add a secret word");
  sVar1 = read(0,&DAT_004040d0,7);
  (&DAT_004040d0)[(int)sVar1] = 0;
  puts("What is you re name ?");
  sVar1 = read(0,&DAT_004040a0,7);
  (&DAT_004040a0)[(int)sVar1] = 0;
  printf("welcome ");
  printf(&DAT_004040a0);
  FUN_0040199a(DAT_004040e8);
  return 0;
}



// ==================================================
// Function: _DT_FINI
// ==================================================

void _DT_FINI(void)

{
  return;
}


