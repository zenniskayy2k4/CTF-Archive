
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___00103fe8 != (undefined *)0x0) {
    iVar1 = (*(code *)PTR___gmon_start___00103fe8)();
  }
  return iVar1;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00103f78)();
  return;
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fd8)(main,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x001011e3) */
/* WARNING: Removing unreachable block (ram,0x001011ef) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x00101224) */
/* WARNING: Removing unreachable block (ram,0x00101230) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_0 == '\0') {
    if (PTR___cxa_finalize_00103ff8 != (undefined *)0x0) {
      __cxa_finalize(__dso_handle);
    }
    deregister_tm_clones();
    completed_0 = 1;
    return;
  }
  return;
}


// Function: is_valid_index

undefined4 is_valid_index(int param_1)

{
  undefined4 uVar1;
  
  if (((param_1 < 0) || (0xb < param_1)) || (counter <= param_1)) {
    uVar1 = 0;
  }
  else {
    uVar1 = 1;
  }
  return uVar1;
}


// Function: is_valid_chunk_size

undefined4 is_valid_chunk_size(int param_1)

{
  undefined4 uVar1;
  
  if ((param_1 < 0) || (0x420 < param_1)) {
    uVar1 = 0;
  }
  else {
    uVar1 = 1;
  }
  return uVar1;
}


// Function: read_flag

void read_flag(void)

{
  FILE *__stream;
  void *__ptr;
  size_t sVar1;
  
  __stream = fopen("flag.txt","r");
  if (__stream == (FILE *)0x0) {
    printf("Could not open the flag.");
  }
  else {
    __ptr = malloc(0x2b1);
    if (__ptr == (void *)0x0) {
      puts("Alloccations failed");
      fclose(__stream);
    }
    else {
      sVar1 = fread(__ptr,1,0x2b0,__stream);
      *(undefined1 *)(sVar1 + (long)__ptr) = 0;
      fclose(__stream);
    }
  }
  return;
}


// Function: clear_memory

void clear_memory(void)

{
  char cVar1;
  long in_FS_OFFSET;
  int local_18;
  int local_14;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  puts("chunk index (0-9): ");
  local_14 = __isoc99_scanf(&DAT_00102054,&local_18);
  if ((local_14 == -1) || (local_14 == 0)) {
    puts("Error reading index!!");
  }
  else {
    cVar1 = is_valid_index(local_18);
    if (cVar1 == '\x01') {
      free(*(void **)(ptr_table + (long)local_18 * 8));
      *(undefined8 *)(ptr_table + (long)local_18 * 8) = 0;
      *(undefined4 *)(ptr_size_table + (long)local_18 * 4) = 0;
    }
    else {
      puts("Invalid chunk index!!");
    }
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: manage_allocation

void manage_allocation(void)

{
  char cVar1;
  long in_FS_OFFSET;
  int local_20;
  int local_1c;
  void *local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if (counter < 0xc) {
    puts("size: ");
    local_1c = __isoc99_scanf(&DAT_00102054,&local_20);
    if ((local_1c == -1) || (local_1c == 0)) {
      puts("Error reading size!");
    }
    else {
      cVar1 = is_valid_chunk_size(local_20);
      if (cVar1 == '\x01') {
        local_18 = malloc((long)local_20);
        if (local_18 != (void *)0x0) {
          *(void **)(ptr_table + (long)counter * 8) = local_18;
          *(int *)(ptr_size_table + (long)counter * 4) = local_20 + 0x10;
          counter = counter + 1;
        }
      }
      else {
        puts("Invalid chunk size!!");
      }
    }
  }
  else {
    puts("Max number of chunks reached!!");
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: read_operation

void read_operation(void)

{
  char cVar1;
  long in_FS_OFFSET;
  int local_18;
  int local_14;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  puts("chunk index (0-9): ");
  local_14 = __isoc99_scanf(&DAT_00102054,&local_18);
  if ((local_14 == -1) || (local_14 == 0)) {
    puts("Error reading index!!");
  }
  else {
    cVar1 = is_valid_index(local_18);
    if (cVar1 == '\x01') {
      puts(*(char **)(ptr_table + (long)local_18 * 8));
    }
    else {
      puts("Invalid chunk index!!");
    }
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: write_operation

void write_operation(void)

{
  char cVar1;
  long in_FS_OFFSET;
  int local_2c;
  int local_28;
  int local_24;
  int local_20;
  int local_1c;
  long local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  puts("chunk index (0-9): ");
  local_24 = __isoc99_scanf(&DAT_00102054,&local_2c);
  if ((local_24 == -1) || (local_24 == 0)) {
    puts("Error reading index!");
  }
  else {
    cVar1 = is_valid_index(local_2c);
    if (cVar1 == '\x01') {
      getchar();
      puts("Enter your text:");
      local_20 = *(int *)(ptr_size_table + (long)local_2c * 4);
      local_18 = *(long *)(ptr_table + (long)local_2c * 8);
      local_28 = 0;
      while (local_28 < local_20) {
        local_1c = getchar();
        if ((local_1c == -1) || (local_1c == 10)) break;
        *(char *)(local_18 + local_28) = (char)local_1c;
        local_28 = local_28 + 1;
      }
    }
    else {
      puts("Invalid chunk index!!");
    }
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: menu_loop

void menu_loop(void)

{
  int iVar1;
  
  do {
    puts("Enter your option: ");
    do {
      iVar1 = getchar();
    } while (iVar1 == 10);
    if (iVar1 == -1) {
      return;
    }
    if (iVar1 < 0x36) {
      if (iVar1 < 10) goto switchD_00101812_caseD_b;
      switch(iVar1) {
      case 10:
        break;
      default:
        goto switchD_00101812_caseD_b;
      case 0x31:
        manage_allocation();
        break;
      case 0x32:
        clear_memory();
        break;
      case 0x33:
        read_operation();
        break;
      case 0x34:
        write_operation();
        break;
      case 0x35:
        puts("Exiting program...");
        return;
      }
    }
    else {
      if (iVar1 == 0x66) {
        read_flag();
        puts("flag_read...");
        goto LAB_0010188b;
      }
switchD_00101812_caseD_b:
      puts("not defined");
    }
LAB_0010188b:
  } while( true );
}


// Function: main

undefined8 main(void)

{
  setvbuf(stdin,(char *)0x0,2,0);
  setvbuf(stdout,(char *)0x0,2,0);
  setvbuf(stderr,(char *)0x0,2,0);
  puts("Menu options:\n1. malloc\n2. free\n3. read\n4. write\n5. quit\n");
  menu_loop();
  return 0;
}


// Function: _fini

void _fini(void)

{
  return;
}

