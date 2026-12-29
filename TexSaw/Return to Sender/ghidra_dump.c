
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___00403fe0 != (undefined *)0x0) {
    iVar1 = (*(code *)PTR___gmon_start___00403fe0)();
  }
  return iVar1;
}


// Function: FUN_00401020

void FUN_00401020(void)

{
  (*(code *)PTR_00403ff8)();
  return;
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00403fd8)(main,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: _dl_relocate_static_pie

void _dl_relocate_static_pie(void)

{
  return;
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x0040111d) */
/* WARNING: Removing unreachable block (ram,0x00401127) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x0040115f) */
/* WARNING: Removing unreachable block (ram,0x00401169) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_0 == '\0') {
    deregister_tm_clones();
    completed_0 = 1;
    return;
  }
  return;
}


// Function: tool

void tool(void)

{
  return;
}


// Function: avenue

void avenue(void)

{
  puts("Package delivered to 0 Address Avenue.\n");
  return;
}


// Function: boulevard

void boulevard(void)

{
  puts("Package delivered to 1 Buffer Boulevard.\n");
  return;
}


// Function: court

void court(void)

{
  puts("Package delivered to 2 Canary Court.\n");
  return;
}


// Function: drive

void drive(long param_1)

{
  puts("Attempting secret delivery to 3 Dangerous Drive...\n");
  if (param_1 == 0x48435344) {
    puts("Success! Secret package delivered.\n");
    system("/bin/sh");
  }
  else {
    puts("Need the secret key to deliver this package.\n");
  }
  return;
}


// Function: deliver

void deliver(void)

{
  int iVar1;
  char local_28 [32];
  
  puts("Where would you like to send your package?\n");
  puts("Some Options:\n0 Address Avenue\n1 Buffer Boulevard\n2 Canary Court\n");
  gets(local_28);
  iVar1 = strcmp(local_28,"0 Address Avenue");
  if (iVar1 == 0) {
    puts("Delivering to 0 Address Avenue...\n");
    avenue();
  }
  else {
    iVar1 = strcmp(local_28,"1 Buffer Boulevard");
    if (iVar1 == 0) {
      puts("Delivering to 1 Buffer Boulevard...\n");
      boulevard();
    }
    else {
      iVar1 = strcmp(local_28,"2 Canary Court");
      if (iVar1 == 0) {
        puts("Delivering to 2 Canary Court...\n");
        court();
      }
      else {
        puts("Sorry, we couldn\'t deliver your package. Returning to sender...\n");
      }
    }
  }
  return;
}


// Function: main

undefined8 main(void)

{
  setbuf(stdout,(char *)0x0);
  setbuf(stdin,(char *)0x0);
  setbuf(stderr,(char *)0x0);
  puts("Our modern and highly secure postal service never fails to deliver your package.\n");
  deliver();
  return 0;
}


// Function: _fini

void _fini(void)

{
  return;
}

