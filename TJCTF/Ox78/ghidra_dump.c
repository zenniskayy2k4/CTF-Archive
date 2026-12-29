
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
  (*(code *)PTR_00103f80)();
  return;
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fd0)(main,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x001011b3) */
/* WARNING: Removing unreachable block (ram,0x001011bf) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x001011f4) */
/* WARNING: Removing unreachable block (ram,0x00101200) */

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


// Function: puts_got_value

undefined * puts_got_value(void)

{
  return PTR_puts_00103fe0;
}


// Function: create_test_file

void create_test_file(void)

{
  int __fd;
  
  umask(0);
  __fd = open("/tmp/test.txt",0);
  close(__fd);
  return;
}


// Function: prevent_fsop

void prevent_fsop(void)

{
  if ((*(long *)(fp + 0xa0) != *(long *)(fp + 0xa0)) ||
     (*(long *)(fp + 0xd8) != *(long *)(fp + 0xd8))) {
    uRam0000000000000000 = 1;
  }
  *(undefined8 *)(fp + 0x68) = 0;
  return;
}


// Function: Ox78

undefined8 Ox78(void)

{
  undefined8 uVar1;
  
  create_test_file();
  testbuf = malloc(0x78);
  fp = fopen("/tmp/test.txt","r");
  puts(
      "I\'m trying to test my FSOP prevention mechanism so I can share it with my coworkers who know nothing about security. It should be foolproof right?\n"
      );
  printf("Here\'s the address of the File Structure: 0x%llx\n",fp);
  uVar1 = puts_got_value();
  printf("I\'m pretty confident you can\'t break out of this, so I\'ll give you a libc leak as well: %p\n\n"
         ,uVar1);
  read(0,fp,0x78);
  prevent_fsop();
  fread(testbuf,1,0x78,fp);
  prevent_fsop();
  return 0;
}


// Function: main

undefined8 main(void)

{
  setvbuf(stdin,(char *)0x0,2,0);
  setvbuf(stdout,(char *)0x0,2,0);
  Ox78();
  return 0;
}


// Function: _fini

void _fini(void)

{
  return;
}

