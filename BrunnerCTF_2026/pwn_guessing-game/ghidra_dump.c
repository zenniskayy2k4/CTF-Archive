
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___00103fd0 != (undefined *)0x0) {
    iVar1 = (*(code *)PTR___gmon_start___00103fd0)();
  }
  return iVar1;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00103ff8)();
  return;
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fc0)(main,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x00101113) */
/* WARNING: Removing unreachable block (ram,0x0010111f) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x00101154) */
/* WARNING: Removing unreachable block (ram,0x00101160) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_0 == '\0') {
    if (PTR___cxa_finalize_00103fe0 != (undefined *)0x0) {
      __cxa_finalize(__dso_handle);
    }
    deregister_tm_clones();
    completed_0 = 1;
    return;
  }
  return;
}


// Function: print_menu

void print_menu(void)

{
  puts("0: Submit");
  puts("1: Answer question");
  return;
}


// Function: read_num

ulonglong read_num(undefined8 param_1)

{
  char local_38 [40];
  ulonglong local_10;
  
  printf("%s",param_1);
  fgets(local_38,0x20,stdin);
  local_10 = strtoull(local_38,(char **)0x0,10);
  memset(local_38,0,0x20);
  return local_10;
}


// Function: submit

void submit(void)

{
  puts(
      "Submit your email here and we will reach out to you - not that it matters anyway, should be impossible."
      );
  fgets(&stack0xfffffffffffffff8,8,stdin);
  return;
}


// Function: print_answers

void print_answers(ulong param_1,ulong param_2)

{
  char *pcVar1;
  ulong uVar2;
  ulong local_10;
  
  for (local_10 = 0; local_10 < 10; local_10 = local_10 + 1) {
    uVar2 = 1L << ((byte)local_10 & 0x3f);
    if ((param_2 & uVar2) == 0) {
      printf("%zu. Not attempted\n",local_10);
    }
    else {
      if ((param_1 & uVar2) == 0) {
        pcVar1 = "Wrong";
      }
      else {
        pcVar1 = "Correct";
      }
      printf("%zu. %s\n",local_10,pcVar1);
    }
  }
  return;
}


// Function: challenge

void challenge(void)

{
  int iVar1;
  uint uVar2;
  time_t tVar3;
  long lVar4;
  ulong *puVar5;
  ulong local_98 [10];
  ulong local_48;
  ulong local_40;
  ulong local_38;
  long local_30;
  long local_28;
  ulong local_20;
  ulong local_10;
  
  puVar5 = local_98;
  for (lVar4 = 0x10; lVar4 != 0; lVar4 = lVar4 + -1) {
    *puVar5 = 0;
    puVar5 = puVar5 + 1;
  }
  tVar3 = time((time_t *)0x0);
  srand((uint)tVar3);
  for (local_10 = 0; local_10 < 10; local_10 = local_10 + 1) {
    iVar1 = rand();
    local_98[local_10] = (long)iVar1;
  }
  puts("Welcome to the Brunnerne Inc. annual Laptop contest.");
  puts("Answer these 10 questions correct (impossible) and win a brand new laptop.");
  while( true ) {
    print_answers(local_48,local_40);
    puts("");
    print_menu();
    local_30 = read_num("Choice: ");
    puts("");
    if (local_30 == 0) break;
    if (local_30 == 1) {
      local_28 = read_num("Index: ");
      local_38 = read_num("Value: ");
      local_20 = 1L << ((byte)local_28 & 0x3f);
      local_40 = local_20 | local_40;
      if (local_98[local_28] == local_38) {
        puts("Correct!\n");
        local_48 = local_20 | local_48;
      }
      else {
        uVar2 = __popcountdi2(local_38 ^ local_98[local_28]);
        printf("Wrong, you got %d bits wrong\n\n",(ulong)uVar2);
      }
    }
  }
  submit();
  return;
}


// Function: main

undefined8 main(void)

{
  setvbuf(stdin,(char *)0x0,2,0);
  setvbuf(stdout,(char *)0x0,2,0);
  setvbuf(stderr,(char *)0x0,2,0);
  challenge();
  return 0;
}


// Function: __popcountdi2

ulong __popcountdi2(ulong param_1)

{
  ulong uVar1;
  
  param_1 = param_1 - (param_1 >> 1 & 0x5555555555555555);
  uVar1 = (param_1 & 0x3333333333333333) + (param_1 >> 2 & 0x3333333333333333);
  return ((uVar1 >> 4) + uVar1 & 0xf0f0f0f0f0f0f0f) * 0x101010101010101 >> 0x38;
}


// Function: _fini

void _fini(void)

{
  return;
}

