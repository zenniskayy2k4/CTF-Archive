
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
  (*(code *)PTR_00104010)();
  return;
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fe0)
            (main,param_2,&stack0x00000008,__libc_csu_init,__libc_csu_fini,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x00101103) */
/* WARNING: Removing unreachable block (ram,0x0010110f) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x00101144) */
/* WARNING: Removing unreachable block (ram,0x00101150) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_7325 == '\0') {
    if (PTR___cxa_finalize_00103ff8 != (undefined *)0x0) {
      __cxa_finalize(__dso_handle);
    }
    deregister_tm_clones();
    completed_7325 = 1;
    return;
  }
  return;
}


// Function: main

undefined8 main(void)

{
  int iVar1;
  ssize_t sVar2;
  char local_38 [40];
  int local_10;
  int local_c;
  
  initialize_flag();
  puts("Give me your password: ");
  sVar2 = read(0,local_38,0x1f);
  local_10 = (int)sVar2;
  local_38[(int)sVar2 + -1] = '\0';
  for (local_c = 0; local_c < local_10 + -1; local_c = local_c + 1) {
    local_38[local_c] = local_38[local_c] + -0x77;
  }
  iVar1 = strcmp(local_38,&DAT_00102020);
  if (iVar1 == 0) {
    puts("Thats the right password!");
    printf("Flag: %s",flagBuffer);
  }
  else {
    puts("Thats not the password!");
  }
  return 0;
}


// Function: initialize_flag

void initialize_flag(void)

{
  FILE *__stream;
  
  __stream = fopen("./flag.txt","r");
  if (__stream == (FILE *)0x0) {
    printf("File \"%s\" not found. If this happens on remote, report to an admin. Otherwise, please place a file \"flag.txt\" next to this binary. Exiting...\n"
           ,"flag.txt");
                    /* WARNING: Subroutine does not return */
    exit(-1);
  }
  fread(flagBuffer,0x100,1,__stream);
  fclose(__stream);
  return;
}


// Function: __libc_csu_init

void __libc_csu_init(EVP_PKEY_CTX *param_1,undefined8 param_2,undefined8 param_3)

{
  long lVar1;
  
  _init(param_1);
  lVar1 = 0;
  do {
    (*(code *)(&__frame_dummy_init_array_entry)[lVar1])((ulong)param_1 & 0xffffffff,param_2,param_3)
    ;
    lVar1 = lVar1 + 1;
  } while (lVar1 != 1);
  return;
}


// Function: __libc_csu_fini

void __libc_csu_fini(void)

{
  return;
}


// Function: _fini

void _fini(void)

{
  return;
}

