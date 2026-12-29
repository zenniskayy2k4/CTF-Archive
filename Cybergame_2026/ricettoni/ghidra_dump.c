
// Function: _init

void _init(void)

{
  if (PTR___gmon_start___00103fe8 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00103fe8)();
  }
  return;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00103f30)();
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

/* WARNING: Removing unreachable block (ram,0x00101303) */
/* WARNING: Removing unreachable block (ram,0x0010130f) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x00101344) */
/* WARNING: Removing unreachable block (ram,0x00101350) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_8061 == '\0') {
    if (PTR___cxa_finalize_00103ff8 != (undefined *)0x0) {
      __cxa_finalize(__dso_handle);
    }
    deregister_tm_clones();
    completed_8061 = 1;
    return;
  }
  return;
}


// Function: init

int init(EVP_PKEY_CTX *ctx)

{
  long lVar1;
  long in_FS_OFFSET;
  uint local_14;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  setvbuf(stdout,(char *)0x0,2,0);
  setvbuf(stdin,(char *)0x0,2,0);
  setvbuf(stderr,(char *)0x0,2,0);
  lVar1 = getrandom(&local_14,4,0);
  if (lVar1 != 4) {
    fwrite("Failed to get random seed\n",1,0x1a,stderr);
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  srand(local_14);
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return 0;
}


// Function: get_random_tag

ulong get_random_tag(void)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  
  iVar1 = rand();
  iVar2 = rand();
  iVar3 = rand();
  iVar4 = rand();
  return (long)iVar3 << 0x10 | (long)iVar1 << 0x30 | (long)iVar2 << 0x20 | (long)iVar4;
}


// Function: MTEalloc

undefined1  [16] MTEalloc(int param_1)

{
  undefined1 auVar1 [16];
  void *pvVar2;
  undefined8 uVar3;
  
  if (param_1 + 0x28 < 1) {
    fwrite("Invalid size for allocation\n",1,0x1c,stderr);
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  pvVar2 = malloc((long)(param_1 + 0x28));
  if (pvVar2 == (void *)0x0) {
    fwrite("Memory allocation failed\n",1,0x19,stderr);
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  uVar3 = get_random_tag();
  *(undefined8 *)((long)pvVar2 + 0x20) = uVar3;
  auVar1._8_8_ = uVar3;
  auVar1._0_8_ = pvVar2;
  return auVar1;
}


// Function: check_tag

bool check_tag(long param_1,ulong param_2)

{
  return param_2 == (param_2 | *(ulong *)(param_1 + 0x20));
}


// Function: MTEfree

void MTEfree(void *param_1,undefined8 param_2)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = check_tag(param_1,param_2);
  if (iVar1 == 0) {
    fwrite("Memory tag mismatch detected!\n",1,0x1e,stderr);
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  uVar2 = get_random_tag();
  *(undefined8 *)((long)param_1 + 0x20) = uVar2;
  free(param_1);
  return;
}


// Function: MTEwrite

void MTEwrite(long param_1,undefined8 param_2,void *param_3,size_t param_4)

{
  int iVar1;
  
  iVar1 = check_tag(param_1,param_2);
  if (iVar1 == 0) {
    fwrite("Memory tag mismatch detected!\n",1,0x1e,stderr);
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  memcpy((void *)(param_1 + 0x28),param_3,param_4);
  return;
}


// Function: MTEread

void MTEread(long param_1,undefined8 param_2,void *param_3,size_t param_4)

{
  int iVar1;
  
  iVar1 = check_tag(param_1,param_2);
  if (iVar1 == 0) {
    fwrite("Memory tag mismatch detected!\n",1,0x1e,stderr);
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  memcpy(param_3,(void *)(param_1 + 0x28),param_4);
  return;
}


// Function: create_recipe

undefined8 create_recipe(void)

{
  long in_FS_OFFSET;
  int local_102c;
  undefined1 local_1028 [16];
  undefined1 local_1018 [4104];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_102c = 0;
  printf("Inserisci la lunghezza della ricetta: ");
  __isoc99_scanf(&DAT_001020a7,&local_102c);
  if ((0 < local_102c) && (local_102c < 0x1001)) {
    local_1028 = MTEalloc(local_102c);
    printf("Inserisci la ricetta: ");
    memset(local_1018,0,0x1000);
    getchar();
    read(0,local_1018,(long)local_102c);
    MTEwrite(local_1028._0_8_,local_1028._8_8_,local_1018,(long)local_102c);
    if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
    return local_1028._0_8_;
  }
  puts("Lunghezza non valida.");
                    /* WARNING: Subroutine does not return */
  exit(1);
}


// Function: view_recipe

void view_recipe(undefined8 param_1,undefined8 param_2)

{
  long in_FS_OFFSET;
  undefined1 local_1018 [4104];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  memset(local_1018,0,0x1000);
  MTEread(param_1,param_2,local_1018,0xfff);
  printf("Ricetta: %s\n",local_1018);
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: delete_recipe

void delete_recipe(undefined8 param_1,undefined8 param_2)

{
  MTEfree(param_1,param_2);
  puts("Ricetta eliminata con successo.");
  return;
}


// Function: read_secret_recipe

void read_secret_recipe(void)

{
  FILE *__stream;
  size_t sVar1;
  long in_FS_OFFSET;
  undefined1 auVar2 [16];
  char local_518 [1279];
  undefined1 local_19;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  __stream = fopen("flag.txt","r");
  if (__stream == (FILE *)0x0) {
    puts("No flag file found!");
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  memset(local_518,0,0x500);
  fread(local_518,1,0x4ff,__stream);
  local_19 = 0;
  fclose(__stream);
  sVar1 = strlen(local_518);
  auVar2 = MTEalloc((int)sVar1 + 1);
  sVar1 = strlen(local_518);
  MTEwrite(auVar2._0_8_,auVar2._8_8_,local_518,sVar1 + 1);
  puts("Ricetta segreta caricata!");
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: main

void main(EVP_PKEY_CTX *param_1)

{
  long lVar1;
  long in_FS_OFFSET;
  undefined1 auVar2 [16];
  int local_134;
  int local_130;
  int local_12c;
  long local_128 [33];
  undefined8 local_20;
  
  local_20 = *(undefined8 *)(in_FS_OFFSET + 0x28);
  init(param_1);
  read_secret_recipe();
  puts("Benvenuti nel ricettario!");
  memset(local_128,0,0x100);
  local_12c = 0;
LAB_00101b5f:
  puts("1. Aggiungi una nuova ricetta");
  puts("2. Visualizza una ricetta");
  puts("3. Elimina una ricetta");
  puts("4. Esci");
  printf("Scegli un\'opzione: ");
  __isoc99_scanf(&DAT_001020a7,&local_134);
  if (local_134 == 4) {
    puts("Uscita dal ricettario. Arrivederci!");
                    /* WARNING: Subroutine does not return */
    exit(0);
  }
  if (local_134 < 5) {
    if (local_134 == 3) {
      printf("Inserisci l\'indice della ricetta da eliminare: ");
      __isoc99_scanf(&DAT_001020a7,&local_130);
      if (((local_130 < 0) || (local_12c <= local_130)) || (local_128[(long)local_130 * 2] == 0)) {
        puts("Indice non valido.");
      }
      else {
        delete_recipe(local_128[(long)local_130 * 2],local_128[(long)local_130 * 2 + 1]);
        local_12c = local_12c + -1;
      }
      goto LAB_00101b5f;
    }
    if (local_134 < 4) {
      if (local_134 == 1) {
        if (local_12c < 0x10) {
          lVar1 = (long)local_12c;
          auVar2 = create_recipe();
          local_128[lVar1 * 2] = auVar2._0_8_;
          local_128[lVar1 * 2 + 1] = auVar2._8_8_;
          local_12c = local_12c + 1;
        }
        else {
          puts("Limite di ricette raggiunto.");
        }
      }
      else {
        if (local_134 != 2) goto LAB_00101da8;
        printf("Inserisci l\'indice della ricetta da visualizzare: ");
        __isoc99_scanf(&DAT_001020a7,&local_130);
        if (((local_130 < 0) || (local_12c <= local_130)) || (local_128[(long)local_130 * 2] == 0))
        {
          puts("Indice non valido.");
        }
        else {
          view_recipe(local_128[(long)local_130 * 2],local_128[(long)local_130 * 2 + 1]);
        }
      }
      goto LAB_00101b5f;
    }
  }
LAB_00101da8:
  puts("Opzione non valida. Riprova.");
  goto LAB_00101b5f;
}


// Function: __libc_csu_init

void __libc_csu_init(undefined4 param_1,undefined8 param_2,undefined8 param_3)

{
  long lVar1;
  
  _init();
  lVar1 = 0;
  do {
    (*(code *)(&__frame_dummy_init_array_entry)[lVar1])(param_1,param_2,param_3);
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

